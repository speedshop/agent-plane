use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    process::ExitCode,
};

const MAX_STEPS: usize = 200_000;
const MAX_CALL_DEPTH: usize = 64;

const FORBIDDEN_IDENTIFIERS: &[&str] = &[
    "import",
    "__import__",
    "load",
    "open",
    "exec",
    "eval",
    "compile",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "os",
    "sys",
    "io",
    "file",
    "subprocess",
    "socket",
    "http",
    "urllib",
    "sh",
    "system",
    "env",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyViolation {
    pub rule: String,
    pub template: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSource {
    pub name: String,
    pub source: String,
}

pub enum PolicyCommand {
    EvalStarlark,
}

#[derive(Debug, Deserialize)]
struct EvalRequest {
    mode: String,
    #[serde(default)]
    rules: Vec<RuleSource>,
    #[serde(default)]
    template: JsonValue,
    #[serde(default)]
    routes: JsonValue,
    #[serde(default)]
    models: Vec<JsonValue>,
    #[serde(default)]
    request: JsonValue,
    #[serde(default)]
    surfaces: Vec<JsonValue>,
    #[serde(default)]
    context: JsonValue,
}

pub fn run(command: PolicyCommand) -> Result<ExitCode> {
    match command {
        PolicyCommand::EvalStarlark => run_eval_starlark_stdin(),
    }
}

fn run_eval_starlark_stdin() -> Result<ExitCode> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context("reading Starlark eval request from stdin")?;
    let req: EvalRequest =
        serde_json::from_str(&input).context("parsing Starlark eval request JSON")?;

    let output = match req.mode.as_str() {
        "check_template" => {
            let violations = check_template_rules(&req.rules, &req.template, &req.routes);
            serde_json::json!({
                "ok": violations.is_empty(),
                "violations": violations,
            })
        }
        "filter_models" => {
            let ctx = if req.context.is_null() {
                &req.template
            } else {
                &req.context
            };
            match filter_models_rules(&req.rules, &req.models, ctx, &req.routes) {
                Ok(models) => serde_json::json!({
                    "ok": true,
                    "models": models,
                }),
                Err(err) => serde_json::json!({
                    "ok": false,
                    "error": err,
                }),
            }
        }
        "rank_surfaces" => {
            match rank_surfaces_rules(&req.rules, &req.request, &req.surfaces) {
                Ok(surfaces) => serde_json::json!({
                    "ok": true,
                    "surfaces": surfaces,
                }),
                Err(err) => serde_json::json!({
                    "ok": false,
                    "error": err,
                }),
            }
        }
        other => bail!("unsupported eval-starlark mode: {other}"),
    };

    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &output)?;
    stdout.write_all(b"\n")?;
    Ok(ExitCode::SUCCESS)
}

pub fn check_template_rules(
    rules: &[RuleSource],
    template: &JsonValue,
    routes: &JsonValue,
) -> Vec<PolicyViolation> {
    let tpl_name = template
        .as_object()
        .and_then(|m| m.get("name"))
        .and_then(JsonValue::as_str)
        .unwrap_or("<unnamed>")
        .to_owned();

    let tpl_val = Value::from_json(template);
    let routes_val = Value::from_json(routes);

    let mut violations = Vec::new();
    for rule in rules {
        match eval_rule_check_template(&rule.source, tpl_val.clone(), routes_val.clone()) {
            Ok(None) => {}
            Ok(Some((msg, field))) => violations.push(PolicyViolation {
                rule: rule.name.clone(),
                template: tpl_name.clone(),
                message: msg,
                field,
            }),
            Err(err) => violations.push(PolicyViolation {
                rule: rule.name.clone(),
                template: tpl_name.clone(),
                message: err,
                field: None,
            }),
        }
    }
    violations
}

pub fn filter_models_rules(
    rules: &[RuleSource],
    models: &[JsonValue],
    context: &JsonValue,
    routes: &JsonValue,
) -> Result<Vec<JsonValue>, String> {
    let mut current = Value::List(models.iter().map(Value::from_json).collect());
    let ctx_val = Value::from_json(context);
    let routes_val = Value::from_json(routes);

    for rule in rules {
        current = eval_rule_filter_models(
            &rule.name,
            &rule.source,
            current,
            ctx_val.clone(),
            routes_val.clone(),
        )?;
    }

    match current {
        Value::List(items) => Ok(items.into_iter().map(|v| v.to_json()).collect()),
        other => Err(format!(
            "filter_models must return a list, got {}",
            other.type_name()
        )),
    }
}

pub fn rank_surfaces_rules(
    rules: &[RuleSource],
    request: &JsonValue,
    surfaces: &[JsonValue],
) -> Result<Vec<JsonValue>, String> {
    let mut current = Value::List(surfaces.iter().map(Value::from_json).collect());
    let req_val = Value::from_json(request);

    for rule in rules {
        current = eval_rule_rank_surfaces(&rule.name, &rule.source, req_val.clone(), current)?;
    }

    match current {
        Value::List(items) => Ok(items.into_iter().map(|v| v.to_json()).collect()),
        other => Err(format!(
            "rank_surfaces must return a list, got {}",
            other.type_name()
        )),
    }
}

fn eval_rule_rank_surfaces(
    rule_name: &str,
    source: &str,
    request: Value,
    surfaces: Value,
) -> Result<Value, String> {
    let program = parse_program(source).map_err(|e| format!("rule {rule_name}: {e}"))?;
    let mut env = Evaluator::new();
    env.exec_module(&program)
        .map_err(|e| format!("rule {rule_name}: {e}"))?;

    let Some(func) = env.functions.get("rank_surfaces").cloned() else {
        return Ok(surfaces);
    };

    let args = match func.params.len() {
        0 => vec![],
        1 => vec![surfaces],
        _ => vec![request, surfaces],
    };

    match env.call_user_func(&func, args) {
        Ok(val @ Value::List(_)) => Ok(val),
        Ok(other) => Err(format!(
            "rule {rule_name}: rank_surfaces must return a list, got {}",
            other.type_name()
        )),
        Err(EvalError::Fail { message, .. }) => Err(format!("rule {rule_name}: {message}")),
        Err(EvalError::Runtime(msg)) => Err(format!("rule {rule_name}: {msg}")),
    }
}

fn eval_rule_check_template(
    source: &str,
    template: Value,
    routes: Value,
) -> Result<Option<(String, Option<String>)>, String> {
    let program = parse_program(source)?;
    let mut env = Evaluator::new();
    env.exec_module(&program)?;

    let Some(func) = env.functions.get("check_template").cloned() else {
        return Ok(None);
    };

    let args = match func.params.len() {
        0 => vec![],
        1 => vec![template],
        _ => vec![template, routes],
    };

    match env.call_user_func(&func, args) {
        Ok(Value::None) | Ok(Value::Bool(true)) => Ok(None),
        Ok(Value::Str(s)) if s.is_empty() => Ok(None),
        Ok(Value::Str(s)) => {
            let field = extract_field_hint(&s);
            Ok(Some((s, field)))
        }
        Ok(Value::Bool(false)) => Ok(Some((
            "check_template returned False".to_owned(),
            None,
        ))),
        Ok(other) => Ok(Some((
            format!("check_template returned unexpected value: {other}"),
            None,
        ))),
        Err(EvalError::Fail { message, field }) => {
            let inferred = field.or_else(|| extract_field_hint(&message));
            Ok(Some((message, inferred)))
        }
        Err(EvalError::Runtime(msg)) => Err(msg),
    }
}

fn eval_rule_filter_models(
    rule_name: &str,
    source: &str,
    models: Value,
    context: Value,
    routes: Value,
) -> Result<Value, String> {
    let program = parse_program(source).map_err(|e| format!("rule {rule_name}: {e}"))?;
    let mut env = Evaluator::new();
    env.exec_module(&program)
        .map_err(|e| format!("rule {rule_name}: {e}"))?;

    let Some(func) = env.functions.get("filter_models").cloned() else {
        return Ok(models);
    };

    let args = match func.params.len() {
        0 => vec![],
        1 => vec![models],
        2 => vec![models, context],
        _ => vec![models, context, routes],
    };

    match env.call_user_func(&func, args) {
        Ok(val @ Value::List(_)) => Ok(val),
        Ok(other) => Err(format!(
            "rule {rule_name}: filter_models must return a list, got {}",
            other.type_name()
        )),
        Err(EvalError::Fail { message, .. }) => Err(format!("rule {rule_name}: {message}")),
        Err(EvalError::Runtime(msg)) => Err(format!("rule {rule_name}: {msg}")),
    }
}

fn extract_field_hint(message: &str) -> Option<String> {
    for token in message.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | ':' | '"' | '\'' | '(' | ')' | '[' | ']')
    }) {
        if (token.starts_with("grants.")
            || token.starts_with("inference.")
            || token.starts_with("sandbox."))
            && token.len() > 8
            && token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Some(token.to_owned());
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    Dict(BTreeMap<String, Value>),
}

impl Value {
    fn from_json(v: &JsonValue) -> Self {
        match v {
            JsonValue::Null => Self::None,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(f) = n.as_f64() {
                    Self::Float(f)
                } else {
                    Self::Int(0)
                }
            }
            JsonValue::String(s) => Self::Str(s.clone()),
            JsonValue::Array(arr) => Self::List(arr.iter().map(Self::from_json).collect()),
            JsonValue::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, val) in map {
                    out.insert(k.clone(), Self::from_json(val));
                }
                Self::Dict(out)
            }
        }
    }

    fn to_json(&self) -> JsonValue {
        match self {
            Self::None => JsonValue::Null,
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Int(i) => JsonValue::from(*i),
            Self::Float(f) => serde_json::Number::from_f64(*f)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null),
            Self::Str(s) => JsonValue::String(s.clone()),
            Self::List(items) => JsonValue::Array(items.iter().map(Self::to_json).collect()),
            Self::Dict(map) => {
                let mut out = JsonMap::new();
                for (k, v) in map {
                    out.insert(k.clone(), v.to_json());
                }
                JsonValue::Object(out)
            }
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            Self::None => false,
            Self::Bool(b) => *b,
            Self::Int(i) => *i != 0,
            Self::Float(f) => *f != 0.0 && !f.is_nan(),
            Self::Str(s) => !s.is_empty(),
            Self::List(v) => !v.is_empty(),
            Self::Dict(m) => !m.is_empty(),
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::None => "NoneType",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Str(_) => "string",
            Self::List(_) => "list",
            Self::Dict(_) => "dict",
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Float(f) => Some(*f),
            _ => None,
        }
    }

    fn compare(&self, other: &Self) -> Result<std::cmp::Ordering, String> {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => Ok(a.cmp(b)),
            (Self::Int(a), Self::Float(b)) => (*a as f64)
                .partial_cmp(b)
                .ok_or_else(|| "cannot compare NaN".to_owned()),
            (Self::Float(a), Self::Int(b)) => a
                .partial_cmp(&(*b as f64))
                .ok_or_else(|| "cannot compare NaN".to_owned()),
            (Self::Float(a), Self::Float(b)) => a
                .partial_cmp(b)
                .ok_or_else(|| "cannot compare NaN".to_owned()),
            (Self::Str(a), Self::Str(b)) => Ok(a.cmp(b)),
            (Self::Bool(a), Self::Bool(b)) => Ok(a.cmp(b)),
            _ => Err(format!(
                "cannot compare {} and {}",
                self.type_name(),
                other.type_name()
            )),
        }
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::Bool(true) => write!(f, "True"),
            Self::Bool(false) => write!(f, "False"),
            Self::Int(i) => write!(f, "{i}"),
            Self::Float(fl) => write!(f, "{fl}"),
            Self::Str(s) => write!(f, "{s}"),
            Self::List(items) => {
                write!(f, "[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    match item {
                        Self::Str(s) => write!(f, "{s:?}")?,
                        other => write!(f, "{other}")?,
                    }
                }
                write!(f, "]")
            }
            Self::Dict(map) => {
                write!(f, "{{")?;
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{k:?}: {v}")?;
                }
                write!(f, "}}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Def,
    Return,
    If,
    Elif,
    Else,
    For,
    In,
    Not,
    And,
    Or,
    Pass,
    Break,
    Continue,
    True,
    False,
    None,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Dot,
    Assign,
    PlusAssign,
    Plus,
    Minus,
    Star,
    Slash,
    SlashSlash,
    Percent,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Newline,
    Indent,
    Dedent,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
}

fn tokenize(source: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut indent_stack: Vec<usize> = vec![0];
    let mut paren_depth: usize = 0;

    let lines: Vec<&str> = source.split('\n').collect();
    for (line_idx, raw_line) in lines.iter().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let bytes = line.as_bytes();
        let mut pos = 0;

        if paren_depth == 0 {
            let mut indent = 0usize;
            while pos < bytes.len() {
                match bytes[pos] {
                    b' ' => {
                        indent += 1;
                        pos += 1;
                    }
                    b'\t' => {
                        indent += 4;
                        pos += 1;
                    }
                    _ => break,
                }
            }
            if pos >= bytes.len() || bytes[pos] == b'#' {
                continue;
            }

            let current_indent = *indent_stack.last().unwrap_or(&0);
            if indent > current_indent {
                indent_stack.push(indent);
                tokens.push(Token {
                    kind: TokenKind::Indent,
                    line: line_no,
                });
            } else if indent < current_indent {
                while indent < *indent_stack.last().unwrap_or(&0) {
                    indent_stack.pop();
                    tokens.push(Token {
                        kind: TokenKind::Dedent,
                        line: line_no,
                    });
                }
                if indent != *indent_stack.last().unwrap_or(&0) {
                    return Err(format!("line {line_no}: inconsistent indentation"));
                }
            }
        }

        while pos < bytes.len() {
            let ch = bytes[pos];
            match ch {
                b' ' | b'\t' => {
                    pos += 1;
                }
                b'#' => break,
                b'(' => {
                    paren_depth += 1;
                    tokens.push(Token {
                        kind: TokenKind::LParen,
                        line: line_no,
                    });
                    pos += 1;
                }
                b')' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    tokens.push(Token {
                        kind: TokenKind::RParen,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'[' => {
                    paren_depth += 1;
                    tokens.push(Token {
                        kind: TokenKind::LBracket,
                        line: line_no,
                    });
                    pos += 1;
                }
                b']' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    tokens.push(Token {
                        kind: TokenKind::RBracket,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'{' => {
                    paren_depth += 1;
                    tokens.push(Token {
                        kind: TokenKind::LBrace,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'}' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    tokens.push(Token {
                        kind: TokenKind::RBrace,
                        line: line_no,
                    });
                    pos += 1;
                }
                b',' => {
                    tokens.push(Token {
                        kind: TokenKind::Comma,
                        line: line_no,
                    });
                    pos += 1;
                }
                b':' => {
                    tokens.push(Token {
                        kind: TokenKind::Colon,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'.' => {
                    tokens.push(Token {
                        kind: TokenKind::Dot,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'+' => {
                    if bytes.get(pos + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::PlusAssign,
                            line: line_no,
                        });
                        pos += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Plus,
                            line: line_no,
                        });
                        pos += 1;
                    }
                }
                b'-' => {
                    tokens.push(Token {
                        kind: TokenKind::Minus,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'*' => {
                    tokens.push(Token {
                        kind: TokenKind::Star,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'/' => {
                    if bytes.get(pos + 1) == Some(&b'/') {
                        tokens.push(Token {
                            kind: TokenKind::SlashSlash,
                            line: line_no,
                        });
                        pos += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Slash,
                            line: line_no,
                        });
                        pos += 1;
                    }
                }
                b'%' => {
                    tokens.push(Token {
                        kind: TokenKind::Percent,
                        line: line_no,
                    });
                    pos += 1;
                }
                b'=' => {
                    if bytes.get(pos + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::Eq,
                            line: line_no,
                        });
                        pos += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Assign,
                            line: line_no,
                        });
                        pos += 1;
                    }
                }
                b'!' => {
                    if bytes.get(pos + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::Ne,
                            line: line_no,
                        });
                        pos += 2;
                    } else {
                        return Err(format!("line {line_no}: unexpected '!' (use 'not')"));
                    }
                }
                b'<' => {
                    if bytes.get(pos + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::Le,
                            line: line_no,
                        });
                        pos += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Lt,
                            line: line_no,
                        });
                        pos += 1;
                    }
                }
                b'>' => {
                    if bytes.get(pos + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::Ge,
                            line: line_no,
                        });
                        pos += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Gt,
                            line: line_no,
                        });
                        pos += 1;
                    }
                }
                b'"' | b'\'' => {
                    let quote = ch;
                    pos += 1;
                    let mut s = String::new();
                    let mut closed = false;
                    while pos < bytes.len() {
                        let c = bytes[pos];
                        if c == b'\\' {
                            pos += 1;
                            if pos >= bytes.len() {
                                return Err(format!("line {line_no}: unterminated escape"));
                            }
                            match bytes[pos] {
                                b'n' => s.push('\n'),
                                b't' => s.push('\t'),
                                b'r' => s.push('\r'),
                                b'\\' => s.push('\\'),
                                b'\'' => s.push('\''),
                                b'"' => s.push('"'),
                                other => {
                                    s.push('\\');
                                    s.push(other as char);
                                }
                            }
                            pos += 1;
                        } else if c == quote {
                            pos += 1;
                            closed = true;
                            break;
                        } else {
                            let rest = &line[pos..];
                            let Some(ch_char) = rest.chars().next() else {
                                break;
                            };
                            s.push(ch_char);
                            pos += ch_char.len_utf8();
                        }
                    }
                    if !closed {
                        return Err(format!("line {line_no}: unterminated string literal"));
                    }
                    tokens.push(Token {
                        kind: TokenKind::Str(s),
                        line: line_no,
                    });
                }
                b'0'..=b'9' => {
                    let start = pos;
                    let mut is_float = false;
                    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                        pos += 1;
                    }
                    if pos < bytes.len()
                        && bytes[pos] == b'.'
                        && bytes.get(pos + 1).is_some_and(u8::is_ascii_digit)
                    {
                        is_float = true;
                        pos += 1;
                        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                            pos += 1;
                        }
                    }
                    let slice = &line[start..pos];
                    if is_float {
                        let val: f64 = slice
                            .parse()
                            .map_err(|_| format!("line {line_no}: invalid float {slice}"))?;
                        tokens.push(Token {
                            kind: TokenKind::Float(val),
                            line: line_no,
                        });
                    } else {
                        let val: i64 = slice
                            .parse()
                            .map_err(|_| format!("line {line_no}: invalid int {slice}"))?;
                        tokens.push(Token {
                            kind: TokenKind::Int(val),
                            line: line_no,
                        });
                    }
                }
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    let start = pos;
                    while pos < bytes.len()
                        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_')
                    {
                        pos += 1;
                    }
                    let word = &line[start..pos];
                    let kind = match word {
                        "def" => TokenKind::Def,
                        "return" => TokenKind::Return,
                        "if" => TokenKind::If,
                        "elif" => TokenKind::Elif,
                        "else" => TokenKind::Else,
                        "for" => TokenKind::For,
                        "in" => TokenKind::In,
                        "not" => TokenKind::Not,
                        "and" => TokenKind::And,
                        "or" => TokenKind::Or,
                        "pass" => TokenKind::Pass,
                        "break" => TokenKind::Break,
                        "continue" => TokenKind::Continue,
                        "True" => TokenKind::True,
                        "False" => TokenKind::False,
                        "None" => TokenKind::None,
                        "import" | "load" => {
                            return Err(format!(
                                "line {line_no}: '{word}' is forbidden in hermetic Starlark sandbox"
                            ));
                        }
                        _ => TokenKind::Ident(word.to_owned()),
                    };
                    tokens.push(Token {
                        kind,
                        line: line_no,
                    });
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unexpected character '{}'",
                        other as char
                    ));
                }
            }
        }

        if paren_depth == 0 {
            tokens.push(Token {
                kind: TokenKind::Newline,
                line: line_no,
            });
        }
    }

    while indent_stack.len() > 1 {
        indent_stack.pop();
        tokens.push(Token {
            kind: TokenKind::Dedent,
            line: lines.len(),
        });
    }
    tokens.push(Token {
        kind: TokenKind::Eof,
        line: lines.len(),
    });
    Ok(tokens)
}

#[derive(Debug, Clone)]
struct FuncDef {
    name: String,
    params: Vec<(String, Option<Expr>)>,
    body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
enum Stmt {
    Def(FuncDef),
    If {
        branches: Vec<(Expr, Vec<Stmt>)>,
        else_body: Vec<Stmt>,
    },
    For {
        targets: Vec<String>,
        iter: Expr,
        body: Vec<Stmt>,
    },
    Return(Option<Expr>),
    Assign {
        name: String,
        value: Expr,
    },
    PlusAssign {
        name: String,
        value: Expr,
    },
    IndexAssign {
        target: String,
        index: Expr,
        value: Expr,
    },
    Expr(Expr),
    Pass,
    Break,
    Continue,
}

#[derive(Debug, Clone)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    FloorDiv,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
    And,
    Or,
}

#[derive(Debug, Clone)]
enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone)]
enum Expr {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Var(String),
    List(Vec<Expr>),
    ListComp {
        elem: Box<Expr>,
        targets: Vec<String>,
        iter: Box<Expr>,
        cond: Option<Box<Expr>>,
    },
    Dict(Vec<(Expr, Expr)>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    #[allow(clippy::enum_variant_names)]
    IfExpr {
        then_expr: Box<Expr>,
        cond: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Attr {
        object: Box<Expr>,
        name: String,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Slice {
        object: Box<Expr>,
        start: Option<Box<Expr>>,
        end: Option<Box<Expr>>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        kwargs: Vec<(String, Expr)>,
    },
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

fn parse_program(source: &str) -> Result<Vec<Stmt>, String> {
    let tokens = tokenize(source)?;
    let mut parser = Parser { tokens, pos: 0 };
    parser.parse_module()
}

impl Parser {
    fn peek(&self) -> &TokenKind {
        self.tokens
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn line(&self) -> usize {
        self.tokens.get(self.pos).map(|t| t.line).unwrap_or(0)
    }

    fn advance(&mut self) -> TokenKind {
        let tok = self
            .tokens
            .get(self.pos)
            .map(|t| t.kind.clone())
            .unwrap_or(TokenKind::Eof);
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: TokenKind) -> Result<(), String> {
        let line = self.line();
        let got = self.advance();
        if got == expected {
            Ok(())
        } else {
            Err(format!("line {line}: expected {expected:?}, got {got:?}"))
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), TokenKind::Newline) {
            self.advance();
        }
    }

    fn parse_module(&mut self) -> Result<Vec<Stmt>, String> {
        let mut stmts = Vec::new();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
            self.skip_newlines();
        }
        Ok(stmts)
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(TokenKind::Colon)?;
        if !matches!(self.peek(), TokenKind::Newline) {
            let stmt = self.parse_simple_stmt()?;
            self.skip_newlines();
            return Ok(vec![stmt]);
        }
        self.skip_newlines();
        self.expect(TokenKind::Indent)?;
        let mut stmts = Vec::new();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Dedent | TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
            self.skip_newlines();
        }
        if matches!(self.peek(), TokenKind::Dedent) {
            self.advance();
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        match self.peek() {
            TokenKind::Def => self.parse_def(),
            TokenKind::If => self.parse_if(),
            TokenKind::For => self.parse_for(),
            _ => {
                let stmt = self.parse_simple_stmt()?;
                if matches!(self.peek(), TokenKind::Newline) {
                    self.advance();
                }
                Ok(stmt)
            }
        }
    }

    fn parse_def(&mut self) -> Result<Stmt, String> {
        self.expect(TokenKind::Def)?;
        let line = self.line();
        let name = match self.advance() {
            TokenKind::Ident(s) => s,
            other => return Err(format!("line {line}: expected function name, got {other:?}")),
        };
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
            let pline = self.line();
            let pname = match self.advance() {
                TokenKind::Ident(s) => s,
                other => return Err(format!("line {pline}: expected param name, got {other:?}")),
            };
            let default = if matches!(self.peek(), TokenKind::Assign) {
                self.advance();
                Some(self.parse_expr()?)
            } else {
                None
            };
            params.push((pname, default));
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        let body = self.parse_block()?;
        Ok(Stmt::Def(FuncDef { name, params, body }))
    }

    fn parse_if(&mut self) -> Result<Stmt, String> {
        self.expect(TokenKind::If)?;
        let cond = self.parse_expr()?;
        let body = self.parse_block()?;
        let mut branches = vec![(cond, body)];
        self.skip_newlines();
        while matches!(self.peek(), TokenKind::Elif) {
            self.advance();
            let c = self.parse_expr()?;
            let b = self.parse_block()?;
            branches.push((c, b));
            self.skip_newlines();
        }
        let else_body = if matches!(self.peek(), TokenKind::Else) {
            self.advance();
            self.parse_block()?
        } else {
            Vec::new()
        };
        Ok(Stmt::If {
            branches,
            else_body,
        })
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.expect(TokenKind::For)?;
        let targets = self.parse_for_targets()?;
        self.expect(TokenKind::In)?;
        let iter = self.parse_expr()?;
        let body = self.parse_block()?;
        Ok(Stmt::For {
            targets,
            iter,
            body,
        })
    }

    fn parse_for_targets(&mut self) -> Result<Vec<String>, String> {
        let mut targets = Vec::new();
        loop {
            let line = self.line();
            match self.advance() {
                TokenKind::Ident(s) => targets.push(s),
                other => {
                    return Err(format!(
                        "line {line}: expected loop variable, got {other:?}"
                    ));
                }
            }
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        Ok(targets)
    }

    fn parse_simple_stmt(&mut self) -> Result<Stmt, String> {
        match self.peek() {
            TokenKind::Pass => {
                self.advance();
                Ok(Stmt::Pass)
            }
            TokenKind::Break => {
                self.advance();
                Ok(Stmt::Break)
            }
            TokenKind::Continue => {
                self.advance();
                Ok(Stmt::Continue)
            }
            TokenKind::Return => {
                self.advance();
                if matches!(
                    self.peek(),
                    TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
                ) {
                    Ok(Stmt::Return(None))
                } else {
                    Ok(Stmt::Return(Some(self.parse_expr()?)))
                }
            }
            _ => {
                let expr = self.parse_expr()?;
                match self.peek() {
                    TokenKind::Assign => {
                        self.advance();
                        let value = self.parse_expr()?;
                        match expr {
                            Expr::Var(name) => Ok(Stmt::Assign { name, value }),
                            Expr::Index { object, index } => match *object {
                                Expr::Var(target) => Ok(Stmt::IndexAssign {
                                    target,
                                    index: *index,
                                    value,
                                }),
                                _ => Err(format!(
                                    "line {}: unsupported indexed assignment target",
                                    self.line()
                                )),
                            },
                            _ => Err(format!("line {}: invalid assignment target", self.line())),
                        }
                    }
                    TokenKind::PlusAssign => {
                        self.advance();
                        let value = self.parse_expr()?;
                        match expr {
                            Expr::Var(name) => Ok(Stmt::PlusAssign { name, value }),
                            _ => Err(format!("line {}: invalid += target", self.line())),
                        }
                    }
                    _ => Ok(Stmt::Expr(expr)),
                }
            }
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        let expr = self.parse_or()?;
        if matches!(self.peek(), TokenKind::If) {
            self.advance();
            let cond = self.parse_or()?;
            self.expect(TokenKind::Else)?;
            let else_expr = self.parse_expr()?;
            Ok(Expr::IfExpr {
                then_expr: Box::new(expr),
                cond: Box::new(cond),
                else_expr: Box::new(else_expr),
            })
        } else {
            Ok(expr)
        }
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), TokenKind::Or) {
            self.advance();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_not()?;
        while matches!(self.peek(), TokenKind::And) {
            self.advance();
            let right = self.parse_not()?;
            left = Expr::Binary {
                op: BinOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), TokenKind::Not) {
            self.advance();
            let expr = self.parse_not()?;
            Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(expr),
            })
        } else {
            self.parse_comparison()
        }
    }

    fn parse_comparison(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek() {
                TokenKind::Eq => BinOp::Eq,
                TokenKind::Ne => BinOp::Ne,
                TokenKind::Lt => BinOp::Lt,
                TokenKind::Le => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::Ge => BinOp::Ge,
                TokenKind::In => BinOp::In,
                TokenKind::Not => {
                    if self
                        .tokens
                        .get(self.pos + 1)
                        .is_some_and(|t| t.kind == TokenKind::In)
                    {
                        self.advance();
                        BinOp::NotIn
                    } else {
                        break;
                    }
                }
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::SlashSlash => BinOp::FloorDiv,
                TokenKind::Percent => BinOp::Mod,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            TokenKind::Minus => {
                self.advance();
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(self.parse_unary()?),
                })
            }
            TokenKind::Plus => {
                self.advance();
                self.parse_unary()
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                TokenKind::Dot => {
                    self.advance();
                    let line = self.line();
                    let name = match self.advance() {
                        TokenKind::Ident(s) => s,
                        other => {
                            return Err(format!(
                                "line {line}: expected attribute name, got {other:?}"
                            ));
                        }
                    };
                    expr = Expr::Attr {
                        object: Box::new(expr),
                        name,
                    };
                }
                TokenKind::LBracket => {
                    self.advance();
                    if matches!(self.peek(), TokenKind::Colon) {
                        self.advance();
                        let end = if matches!(self.peek(), TokenKind::RBracket) {
                            None
                        } else {
                            Some(Box::new(self.parse_expr()?))
                        };
                        self.expect(TokenKind::RBracket)?;
                        expr = Expr::Slice {
                            object: Box::new(expr),
                            start: None,
                            end,
                        };
                    } else {
                        let first = self.parse_expr()?;
                        if matches!(self.peek(), TokenKind::Colon) {
                            self.advance();
                            let end = if matches!(self.peek(), TokenKind::RBracket) {
                                None
                            } else {
                                Some(Box::new(self.parse_expr()?))
                            };
                            self.expect(TokenKind::RBracket)?;
                            expr = Expr::Slice {
                                object: Box::new(expr),
                                start: Some(Box::new(first)),
                                end,
                            };
                        } else {
                            self.expect(TokenKind::RBracket)?;
                            expr = Expr::Index {
                                object: Box::new(expr),
                                index: Box::new(first),
                            };
                        }
                    }
                }
                TokenKind::LParen => {
                    self.advance();
                    let mut args = Vec::new();
                    let mut kwargs = Vec::new();
                    while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
                        if let TokenKind::Ident(kw) = self.peek().clone()
                            && self
                                .tokens
                                .get(self.pos + 1)
                                .is_some_and(|t| t.kind == TokenKind::Assign)
                        {
                            self.advance();
                            self.advance();
                            let val = self.parse_expr()?;
                            kwargs.push((kw, val));
                        } else {
                            args.push(self.parse_expr()?);
                        }
                        if matches!(self.peek(), TokenKind::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RParen)?;
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                        kwargs,
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let line = self.line();
        match self.advance() {
            TokenKind::None => Ok(Expr::None),
            TokenKind::True => Ok(Expr::Bool(true)),
            TokenKind::False => Ok(Expr::Bool(false)),
            TokenKind::Int(i) => Ok(Expr::Int(i)),
            TokenKind::Float(f) => Ok(Expr::Float(f)),
            TokenKind::Str(s) => Ok(Expr::Str(s)),
            TokenKind::Ident(s) => Ok(Expr::Var(s)),
            TokenKind::LParen => {
                if matches!(self.peek(), TokenKind::RParen) {
                    self.advance();
                    return Ok(Expr::List(Vec::new()));
                }
                let first = self.parse_expr()?;
                if matches!(self.peek(), TokenKind::Comma) {
                    let mut items = vec![first];
                    while matches!(self.peek(), TokenKind::Comma) {
                        self.advance();
                        if matches!(self.peek(), TokenKind::RParen) {
                            break;
                        }
                        items.push(self.parse_expr()?);
                    }
                    self.expect(TokenKind::RParen)?;
                    Ok(Expr::List(items))
                } else {
                    self.expect(TokenKind::RParen)?;
                    Ok(first)
                }
            }
            TokenKind::LBracket => {
                if matches!(self.peek(), TokenKind::RBracket) {
                    self.advance();
                    return Ok(Expr::List(Vec::new()));
                }
                let first = self.parse_expr()?;
                if matches!(self.peek(), TokenKind::For) {
                    self.advance();
                    let targets = self.parse_for_targets()?;
                    self.expect(TokenKind::In)?;
                    let iter = self.parse_or()?;
                    let cond = if matches!(self.peek(), TokenKind::If) {
                        self.advance();
                        Some(Box::new(self.parse_expr()?))
                    } else {
                        None
                    };
                    self.expect(TokenKind::RBracket)?;
                    Ok(Expr::ListComp {
                        elem: Box::new(first),
                        targets,
                        iter: Box::new(iter),
                        cond,
                    })
                } else {
                    let mut items = vec![first];
                    while matches!(self.peek(), TokenKind::Comma) {
                        self.advance();
                        if matches!(self.peek(), TokenKind::RBracket) {
                            break;
                        }
                        items.push(self.parse_expr()?);
                    }
                    self.expect(TokenKind::RBracket)?;
                    Ok(Expr::List(items))
                }
            }
            TokenKind::LBrace => {
                let mut pairs = Vec::new();
                while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                    let k = self.parse_expr()?;
                    self.expect(TokenKind::Colon)?;
                    let v = self.parse_expr()?;
                    pairs.push((k, v));
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace)?;
                Ok(Expr::Dict(pairs))
            }
            other => Err(format!("line {line}: unexpected token {other:?}")),
        }
    }
}

enum EvalError {
    Fail {
        message: String,
        field: Option<String>,
    },
    Runtime(String),
}

enum ControlFlow {
    None,
    Return(Value),
    Break,
    Continue,
}

struct Evaluator {
    globals: BTreeMap<String, Value>,
    functions: BTreeMap<String, FuncDef>,
    steps: usize,
    depth: usize,
}

impl Evaluator {
    fn new() -> Self {
        Self {
            globals: BTreeMap::new(),
            functions: BTreeMap::new(),
            steps: 0,
            depth: 0,
        }
    }

    fn tick(&mut self) -> Result<(), EvalError> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(EvalError::Runtime(
                "Starlark execution exceeded step budget".to_owned(),
            ));
        }
        Ok(())
    }

    fn exec_module(&mut self, stmts: &[Stmt]) -> Result<(), String> {
        let mut locals = BTreeMap::new();
        for stmt in stmts {
            match stmt {
                Stmt::Def(def) => {
                    self.functions.insert(def.name.clone(), def.clone());
                }
                _ => match self.exec_stmt(stmt, &mut locals) {
                    Ok(ControlFlow::None) => {}
                    Ok(_) => return Err("unexpected return/break/continue at module top level".to_owned()),
                    Err(EvalError::Fail { message, .. }) => return Err(message),
                    Err(EvalError::Runtime(msg)) => return Err(msg),
                },
            }
        }
        self.globals.extend(locals);
        Ok(())
    }

    fn call_user_func(&mut self, func: &FuncDef, args: Vec<Value>) -> Result<Value, EvalError> {
        if self.depth >= MAX_CALL_DEPTH {
            return Err(EvalError::Runtime(
                "Starlark recursion depth exceeded".to_owned(),
            ));
        }
        self.depth += 1;
        let mut locals = BTreeMap::new();
        for (idx, (param, default)) in func.params.iter().enumerate() {
            if let Some(val) = args.get(idx) {
                locals.insert(param.clone(), val.clone());
            } else if let Some(def_expr) = default {
                let val = self.eval_expr(def_expr, &locals)?;
                locals.insert(param.clone(), val);
            } else {
                self.depth -= 1;
                return Err(EvalError::Runtime(format!(
                    "{}() missing required argument '{}'",
                    func.name, param
                )));
            }
        }

        let res = self.exec_block(&func.body, &mut locals);
        self.depth -= 1;
        match res? {
            ControlFlow::Return(v) => Ok(v),
            _ => Ok(Value::None),
        }
    }

    fn exec_block(
        &mut self,
        stmts: &[Stmt],
        locals: &mut BTreeMap<String, Value>,
    ) -> Result<ControlFlow, EvalError> {
        for stmt in stmts {
            let flow = self.exec_stmt(stmt, locals)?;
            if !matches!(flow, ControlFlow::None) {
                return Ok(flow);
            }
        }
        Ok(ControlFlow::None)
    }

    fn exec_stmt(
        &mut self,
        stmt: &Stmt,
        locals: &mut BTreeMap<String, Value>,
    ) -> Result<ControlFlow, EvalError> {
        self.tick()?;
        match stmt {
            Stmt::Pass => Ok(ControlFlow::None),
            Stmt::Break => Ok(ControlFlow::Break),
            Stmt::Continue => Ok(ControlFlow::Continue),
            Stmt::Def(def) => {
                self.functions.insert(def.name.clone(), def.clone());
                Ok(ControlFlow::None)
            }
            Stmt::Return(expr) => {
                let v = match expr {
                    Some(e) => self.eval_expr(e, locals)?,
                    None => Value::None,
                };
                Ok(ControlFlow::Return(v))
            }
            Stmt::Assign { name, value } => {
                let v = self.eval_expr(value, locals)?;
                locals.insert(name.clone(), v);
                Ok(ControlFlow::None)
            }
            Stmt::PlusAssign { name, value } => {
                let rhs = self.eval_expr(value, locals)?;
                let lhs = locals
                    .get(name)
                    .or_else(|| self.globals.get(name))
                    .cloned()
                    .ok_or_else(|| EvalError::Runtime(format!("undefined variable '{name}'")))?;
                let combined = self.eval_binary(BinOp::Add, lhs, rhs)?;
                locals.insert(name.clone(), combined);
                Ok(ControlFlow::None)
            }
            Stmt::IndexAssign {
                target,
                index,
                value,
            } => {
                let idx_val = self.eval_expr(index, locals)?;
                let val = self.eval_expr(value, locals)?;
                let container = locals
                    .get_mut(target)
                    .ok_or_else(|| EvalError::Runtime(format!("undefined variable '{target}'")))?;
                match (container, idx_val) {
                    (Value::Dict(map), Value::Str(k)) => {
                        map.insert(k, val);
                        Ok(ControlFlow::None)
                    }
                    (Value::List(list), Value::Int(i)) => {
                        let len = list.len() as i64;
                        let norm = if i < 0 { len + i } else { i };
                        if norm < 0 || norm >= len {
                            return Err(EvalError::Runtime("list index out of range".to_owned()));
                        }
                        list[norm as usize] = val;
                        Ok(ControlFlow::None)
                    }
                    _ => Err(EvalError::Runtime("invalid index assignment".to_owned())),
                }
            }
            Stmt::Expr(expr) => {
                if let Expr::Call { callee, args, .. } = expr
                    && let Expr::Attr { object, name } = callee.as_ref()
                    && let Expr::Var(var_name) = object.as_ref()
                    && matches!(name.as_str(), "append" | "extend")
                {
                    let evaluated: Result<Vec<Value>, EvalError> =
                        args.iter().map(|a| self.eval_expr(a, locals)).collect();
                    let evaluated = evaluated?;
                    if let Some(Value::List(list)) = locals.get_mut(var_name) {
                        if name == "append" && evaluated.len() == 1 {
                            list.push(evaluated[0].clone());
                            return Ok(ControlFlow::None);
                        } else if name == "extend"
                            && evaluated.len() == 1
                            && let Value::List(extra) = &evaluated[0]
                        {
                            list.extend(extra.iter().cloned());
                            return Ok(ControlFlow::None);
                        }
                    }
                }
                let _ = self.eval_expr(expr, locals)?;
                Ok(ControlFlow::None)
            }
            Stmt::If {
                branches,
                else_body,
            } => {
                for (cond, body) in branches {
                    if self.eval_expr(cond, locals)?.is_truthy() {
                        return self.exec_block(body, locals);
                    }
                }
                self.exec_block(else_body, locals)
            }
            Stmt::For {
                targets,
                iter,
                body,
            } => {
                let items = self.eval_iterable(iter, locals)?;
                for item in items {
                    self.tick()?;
                    bind_targets(targets, item, locals)?;
                    match self.exec_block(body, locals)? {
                        ControlFlow::None | ControlFlow::Continue => {}
                        ControlFlow::Break => break,
                        ret @ ControlFlow::Return(_) => return Ok(ret),
                    }
                }
                Ok(ControlFlow::None)
            }
        }
    }

    fn eval_iterable(
        &mut self,
        expr: &Expr,
        locals: &BTreeMap<String, Value>,
    ) -> Result<Vec<Value>, EvalError> {
        match self.eval_expr(expr, locals)? {
            Value::List(v) => Ok(v),
            Value::Dict(m) => Ok(m.into_keys().map(Value::Str).collect()),
            Value::Str(s) => Ok(s.chars().map(|c| Value::Str(c.to_string())).collect()),
            other => Err(EvalError::Runtime(format!(
                "{} is not iterable",
                other.type_name()
            ))),
        }
    }

    fn eval_expr(
        &mut self,
        expr: &Expr,
        locals: &BTreeMap<String, Value>,
    ) -> Result<Value, EvalError> {
        self.tick()?;
        match expr {
            Expr::None => Ok(Value::None),
            Expr::Bool(b) => Ok(Value::Bool(*b)),
            Expr::Int(i) => Ok(Value::Int(*i)),
            Expr::Float(f) => Ok(Value::Float(*f)),
            Expr::Str(s) => Ok(Value::Str(s.clone())),
            Expr::Var(name) => {
                if let Some(v) = locals.get(name) {
                    Ok(v.clone())
                } else if let Some(v) = self.globals.get(name) {
                    Ok(v.clone())
                } else if FORBIDDEN_IDENTIFIERS.contains(&name.as_str()) {
                    Err(EvalError::Runtime(format!(
                        "'{name}' is forbidden in hermetic Starlark sandbox"
                    )))
                } else {
                    Err(EvalError::Runtime(format!("undefined identifier '{name}'")))
                }
            }
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.eval_expr(item, locals)?);
                }
                Ok(Value::List(out))
            }
            Expr::ListComp {
                elem,
                targets,
                iter,
                cond,
            } => {
                let items = self.eval_iterable(iter, locals)?;
                let mut out = Vec::new();
                for item in items {
                    self.tick()?;
                    let mut comp_locals = locals.clone();
                    bind_targets(targets, item, &mut comp_locals)?;
                    if let Some(c) = cond
                        && !self.eval_expr(c, &comp_locals)?.is_truthy()
                    {
                        continue;
                    }
                    out.push(self.eval_expr(elem, &comp_locals)?);
                }
                Ok(Value::List(out))
            }
            Expr::Dict(pairs) => {
                let mut map = BTreeMap::new();
                for (k, v) in pairs {
                    let key = match self.eval_expr(k, locals)? {
                        Value::Str(s) => s,
                        other => {
                            return Err(EvalError::Runtime(format!(
                                "dict key must be string, got {}",
                                other.type_name()
                            )));
                        }
                    };
                    let val = self.eval_expr(v, locals)?;
                    map.insert(key, val);
                }
                Ok(Value::Dict(map))
            }
            Expr::Unary { op, expr } => {
                let v = self.eval_expr(expr, locals)?;
                match op {
                    UnaryOp::Not => Ok(Value::Bool(!v.is_truthy())),
                    UnaryOp::Neg => match v {
                        Value::Int(i) => Ok(Value::Int(-i)),
                        Value::Float(f) => Ok(Value::Float(-f)),
                        other => Err(EvalError::Runtime(format!(
                            "cannot negate {}",
                            other.type_name()
                        ))),
                    },
                }
            }
            Expr::Binary { op, left, right } => match op {
                BinOp::And => {
                    let l = self.eval_expr(left, locals)?;
                    if !l.is_truthy() {
                        Ok(l)
                    } else {
                        self.eval_expr(right, locals)
                    }
                }
                BinOp::Or => {
                    let l = self.eval_expr(left, locals)?;
                    if l.is_truthy() {
                        Ok(l)
                    } else {
                        self.eval_expr(right, locals)
                    }
                }
                _ => {
                    let l = self.eval_expr(left, locals)?;
                    let r = self.eval_expr(right, locals)?;
                    self.eval_binary(op.clone(), l, r)
                }
            },
            Expr::IfExpr {
                then_expr,
                cond,
                else_expr,
            } => {
                if self.eval_expr(cond, locals)?.is_truthy() {
                    self.eval_expr(then_expr, locals)
                } else {
                    self.eval_expr(else_expr, locals)
                }
            }
            Expr::Index { object, index } => {
                let obj = self.eval_expr(object, locals)?;
                let idx = self.eval_expr(index, locals)?;
                match (obj, idx) {
                    (Value::Dict(map), Value::Str(k)) => map
                        .get(&k)
                        .cloned()
                        .ok_or_else(|| EvalError::Runtime(format!("key {k:?} not found in dict"))),
                    (Value::List(list), Value::Int(i)) => {
                        let len = list.len() as i64;
                        let norm = if i < 0 { len + i } else { i };
                        if norm < 0 || norm >= len {
                            Err(EvalError::Runtime("list index out of range".to_owned()))
                        } else {
                            Ok(list[norm as usize].clone())
                        }
                    }
                    (Value::Str(s), Value::Int(i)) => {
                        let chars: Vec<char> = s.chars().collect();
                        let len = chars.len() as i64;
                        let norm = if i < 0 { len + i } else { i };
                        if norm < 0 || norm >= len {
                            Err(EvalError::Runtime("string index out of range".to_owned()))
                        } else {
                            Ok(Value::Str(chars[norm as usize].to_string()))
                        }
                    }
                    (o, i) => Err(EvalError::Runtime(format!(
                        "cannot index {} with {}",
                        o.type_name(),
                        i.type_name()
                    ))),
                }
            }
            Expr::Slice { object, start, end } => {
                let obj = self.eval_expr(object, locals)?;
                let start_i = match start {
                    Some(e) => match self.eval_expr(e, locals)? {
                        Value::Int(i) => Some(i),
                        Value::None => None,
                        other => {
                            return Err(EvalError::Runtime(format!(
                                "slice index must be int, got {}",
                                other.type_name()
                            )));
                        }
                    },
                    None => None,
                };
                let end_i = match end {
                    Some(e) => match self.eval_expr(e, locals)? {
                        Value::Int(i) => Some(i),
                        Value::None => None,
                        other => {
                            return Err(EvalError::Runtime(format!(
                                "slice index must be int, got {}",
                                other.type_name()
                            )));
                        }
                    },
                    None => None,
                };
                match obj {
                    Value::List(list) => {
                        let (s, e) = normalize_slice(list.len(), start_i, end_i);
                        Ok(Value::List(list[s..e].to_vec()))
                    }
                    Value::Str(s) => {
                        let chars: Vec<char> = s.chars().collect();
                        let (st, en) = normalize_slice(chars.len(), start_i, end_i);
                        Ok(Value::Str(chars[st..en].iter().collect()))
                    }
                    other => Err(EvalError::Runtime(format!(
                        "cannot slice {}",
                        other.type_name()
                    ))),
                }
            }
            Expr::Attr { object, name } => {
                let obj = self.eval_expr(object, locals)?;
                match obj {
                    Value::Dict(map) => map
                        .get(name)
                        .cloned()
                        .ok_or_else(|| EvalError::Runtime(format!("dict has no attribute '{name}'"))),
                    other => Err(EvalError::Runtime(format!(
                        "{} has no attribute '{name}'",
                        other.type_name()
                    ))),
                }
            }
            Expr::Call {
                callee,
                args,
                kwargs,
            } => {
                let eval_args: Result<Vec<Value>, EvalError> =
                    args.iter().map(|a| self.eval_expr(a, locals)).collect();
                let eval_args = eval_args?;
                let mut eval_kwargs = BTreeMap::new();
                for (k, v) in kwargs {
                    eval_kwargs.insert(k.clone(), self.eval_expr(v, locals)?);
                }

                match callee.as_ref() {
                    Expr::Var(name) => self.call_function(name, eval_args, eval_kwargs),
                    Expr::Attr { object, name } => {
                        let obj = self.eval_expr(object, locals)?;
                        self.call_method(obj, name, eval_args, eval_kwargs)
                    }
                    _ => Err(EvalError::Runtime("expression is not callable".to_owned())),
                }
            }
        }
    }

    fn eval_binary(&self, op: BinOp, left: Value, right: Value) -> Result<Value, EvalError> {
        match op {
            BinOp::Eq => Ok(Value::Bool(left == right)),
            BinOp::Ne => Ok(Value::Bool(left != right)),
            BinOp::Lt => Ok(Value::Bool(
                left.compare(&right)
                    .map_err(EvalError::Runtime)?
                    .is_lt(),
            )),
            BinOp::Le => Ok(Value::Bool(
                left.compare(&right)
                    .map_err(EvalError::Runtime)?
                    .is_le(),
            )),
            BinOp::Gt => Ok(Value::Bool(
                left.compare(&right)
                    .map_err(EvalError::Runtime)?
                    .is_gt(),
            )),
            BinOp::Ge => Ok(Value::Bool(
                left.compare(&right)
                    .map_err(EvalError::Runtime)?
                    .is_ge(),
            )),
            BinOp::In => Ok(Value::Bool(contains(&right, &left)?)),
            BinOp::NotIn => Ok(Value::Bool(!contains(&right, &left)?)),
            BinOp::Add => match (left, right) {
                (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.saturating_add(b))),
                (Value::Float(a), Value::Float(b)) => Ok(Value::Float(a + b)),
                (Value::Int(a), Value::Float(b)) => Ok(Value::Float(a as f64 + b)),
                (Value::Float(a), Value::Int(b)) => Ok(Value::Float(a + b as f64)),
                (Value::Str(a), Value::Str(b)) => Ok(Value::Str(format!("{a}{b}"))),
                (Value::List(mut a), Value::List(b)) => {
                    a.extend(b);
                    Ok(Value::List(a))
                }
                (a, b) => Err(EvalError::Runtime(format!(
                    "cannot add {} and {}",
                    a.type_name(),
                    b.type_name()
                ))),
            },
            BinOp::Sub => match (left, right) {
                (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.saturating_sub(b))),
                (a, b) => match (a.as_f64(), b.as_f64()) {
                    (Some(af), Some(bf)) => Ok(Value::Float(af - bf)),
                    _ => Err(EvalError::Runtime(format!(
                        "cannot subtract {} and {}",
                        a.type_name(),
                        b.type_name()
                    ))),
                },
            },
            BinOp::Mul => match (left, right) {
                (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.saturating_mul(b))),
                (a, b) => match (a.as_f64(), b.as_f64()) {
                    (Some(af), Some(bf)) => Ok(Value::Float(af * bf)),
                    _ => Err(EvalError::Runtime(format!(
                        "cannot multiply {} and {}",
                        a.type_name(),
                        b.type_name()
                    ))),
                },
            },
            BinOp::Div => match (left.as_f64(), right.as_f64()) {
                (Some(_), Some(0.0)) => {
                    Err(EvalError::Runtime("division by zero".to_owned()))
                }
                (Some(a), Some(b)) => Ok(Value::Float(a / b)),
                _ => Err(EvalError::Runtime("invalid operands for /".to_owned())),
            },
            BinOp::FloorDiv => match (left, right) {
                (Value::Int(_), Value::Int(0)) => {
                    Err(EvalError::Runtime("division by zero".to_owned()))
                }
                (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.div_euclid(b))),
                _ => Err(EvalError::Runtime("invalid operands for //".to_owned())),
            },
            BinOp::Mod => match (left, right) {
                (Value::Int(_), Value::Int(0)) => {
                    Err(EvalError::Runtime("modulo by zero".to_owned()))
                }
                (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.rem_euclid(b))),
                _ => Err(EvalError::Runtime("invalid operands for %".to_owned())),
            },
            BinOp::And | BinOp::Or => unreachable!(),
        }
    }

    fn call_function(
        &mut self,
        name: &str,
        args: Vec<Value>,
        kwargs: BTreeMap<String, Value>,
    ) -> Result<Value, EvalError> {
        if FORBIDDEN_IDENTIFIERS.contains(&name) {
            return Err(EvalError::Runtime(format!(
                "'{name}' is forbidden in hermetic Starlark sandbox"
            )));
        }
        if let Some(func) = self.functions.get(name).cloned() {
            return self.call_user_func(&func, args);
        }
        match name {
            "fail" => {
                let field = kwargs.get("attr").or_else(|| kwargs.get("field")).map(|v| v.to_string());
                let msg = if args.is_empty() {
                    "policy rule failed".to_owned()
                } else {
                    args.iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                Err(EvalError::Fail {
                    message: msg,
                    field,
                })
            }
            "len" => {
                let arg = args
                    .first()
                    .ok_or_else(|| EvalError::Runtime("len() expects 1 argument".to_owned()))?;
                let n = match arg {
                    Value::List(v) => v.len(),
                    Value::Dict(m) => m.len(),
                    Value::Str(s) => s.chars().count(),
                    other => {
                        return Err(EvalError::Runtime(format!(
                            "len() not supported for {}",
                            other.type_name()
                        )));
                    }
                };
                Ok(Value::Int(n as i64))
            }
            "any" => {
                let items = match args.first() {
                    Some(Value::List(v)) => v,
                    _ => return Err(EvalError::Runtime("any() expects a list".to_owned())),
                };
                Ok(Value::Bool(items.iter().any(Value::is_truthy)))
            }
            "all" => {
                let items = match args.first() {
                    Some(Value::List(v)) => v,
                    _ => return Err(EvalError::Runtime("all() expects a list".to_owned())),
                };
                Ok(Value::Bool(items.iter().all(Value::is_truthy)))
            }
            "sorted" => {
                let mut items = match args.first() {
                    Some(Value::List(v)) => v.clone(),
                    Some(Value::Dict(m)) => m.keys().cloned().map(Value::Str).collect(),
                    _ => {
                        return Err(EvalError::Runtime(
                            "sorted() expects a list or dict".to_owned(),
                        ));
                    }
                };
                let reverse = kwargs
                    .get("reverse")
                    .map(Value::is_truthy)
                    .unwrap_or(false);
                let mut sort_err: Option<String> = None;
                items.sort_by(|a, b| match a.compare(b) {
                    Ok(ord) => {
                        if reverse {
                            ord.reverse()
                        } else {
                            ord
                        }
                    }
                    Err(e) => {
                        sort_err = Some(e);
                        std::cmp::Ordering::Equal
                    }
                });
                if let Some(e) = sort_err {
                    return Err(EvalError::Runtime(e));
                }
                Ok(Value::List(items))
            }
            "min" | "max" => {
                let want_max = name == "max";
                let items: Vec<Value> = if args.len() == 1 {
                    match &args[0] {
                        Value::List(v) => v.clone(),
                        _ => {
                            return Err(EvalError::Runtime(format!(
                                "{name}() expects a non-empty list or multiple args"
                            )));
                        }
                    }
                } else {
                    args
                };
                if items.is_empty() {
                    return Err(EvalError::Runtime(format!("{name}() arg is empty")));
                }
                let mut best = items[0].clone();
                for item in &items[1..] {
                    let ord = item.compare(&best).map_err(EvalError::Runtime)?;
                    if (want_max && ord.is_gt()) || (!want_max && ord.is_lt()) {
                        best = item.clone();
                    }
                }
                Ok(best)
            }
            "str" => Ok(Value::Str(
                args.first().map(|v| v.to_string()).unwrap_or_default(),
            )),
            "bool" => Ok(Value::Bool(
                args.first().map(Value::is_truthy).unwrap_or(false),
            )),
            "int" => match args.first() {
                Some(Value::Int(i)) => Ok(Value::Int(*i)),
                Some(Value::Float(f)) => Ok(Value::Int(*f as i64)),
                Some(Value::Bool(b)) => Ok(Value::Int(if *b { 1 } else { 0 })),
                Some(Value::Str(s)) => s
                    .trim()
                    .parse::<i64>()
                    .map(Value::Int)
                    .map_err(|_| EvalError::Runtime(format!("invalid int: {s:?}"))),
                _ => Err(EvalError::Runtime("invalid argument to int()".to_owned())),
            },
            "float" => match args.first() {
                Some(Value::Float(f)) => Ok(Value::Float(*f)),
                Some(Value::Int(i)) => Ok(Value::Float(*i as f64)),
                Some(Value::Str(s)) => s
                    .trim()
                    .parse::<f64>()
                    .map(Value::Float)
                    .map_err(|_| EvalError::Runtime(format!("invalid float: {s:?}"))),
                _ => Err(EvalError::Runtime("invalid argument to float()".to_owned())),
            },
            "list" | "tuple" | "set" => match args.first() {
                None => Ok(Value::List(Vec::new())),
                Some(Value::List(v)) => Ok(Value::List(v.clone())),
                Some(Value::Dict(m)) => Ok(Value::List(m.keys().cloned().map(Value::Str).collect())),
                Some(Value::Str(s)) => Ok(Value::List(
                    s.chars().map(|c| Value::Str(c.to_string())).collect(),
                )),
                Some(other) => Err(EvalError::Runtime(format!(
                    "{name}() cannot convert {}",
                    other.type_name()
                ))),
            },
            "dict" => match args.first() {
                None => Ok(Value::Dict(BTreeMap::new())),
                Some(Value::Dict(m)) => Ok(Value::Dict(m.clone())),
                _ => Err(EvalError::Runtime("invalid argument to dict()".to_owned())),
            },
            "type" => match args.first() {
                Some(v) => Ok(Value::Str(v.type_name().to_owned())),
                None => Err(EvalError::Runtime("type() expects 1 argument".to_owned())),
            },
            "range" => {
                let (start, stop, step) = match args.as_slice() {
                    [Value::Int(stop)] => (0, *stop, 1),
                    [Value::Int(start), Value::Int(stop)] => (*start, *stop, 1),
                    [Value::Int(start), Value::Int(stop), Value::Int(step)] => {
                        if *step == 0 {
                            return Err(EvalError::Runtime("range() step cannot be 0".to_owned()));
                        }
                        (*start, *stop, *step)
                    }
                    _ => return Err(EvalError::Runtime("invalid arguments to range()".to_owned())),
                };
                let mut out = Vec::new();
                let mut cur = start;
                while (step > 0 && cur < stop) || (step < 0 && cur > stop) {
                    if out.len() > 10_000 {
                        return Err(EvalError::Runtime("range() too large".to_owned()));
                    }
                    out.push(Value::Int(cur));
                    cur += step;
                }
                Ok(Value::List(out))
            }
            "enumerate" => match args.first() {
                Some(Value::List(items)) => Ok(Value::List(
                    items
                        .iter()
                        .enumerate()
                        .map(|(i, v)| Value::List(vec![Value::Int(i as i64), v.clone()]))
                        .collect(),
                )),
                _ => Err(EvalError::Runtime("enumerate() expects a list".to_owned())),
            },
            other => Err(EvalError::Runtime(format!("unknown function '{other}'"))),
        }
    }

    fn call_method(
        &self,
        obj: Value,
        method: &str,
        args: Vec<Value>,
        kwargs: BTreeMap<String, Value>,
    ) -> Result<Value, EvalError> {
        match (obj, method) {
            (Value::Dict(map), "get") => {
                let key = match args.first() {
                    Some(Value::Str(s)) => s,
                    _ => return Err(EvalError::Runtime("dict.get() expects string key".to_owned())),
                };
                let default = args
                    .get(1)
                    .or_else(|| kwargs.get("default"))
                    .cloned()
                    .unwrap_or(Value::None);
                Ok(map.get(key).cloned().unwrap_or(default))
            }
            (Value::Dict(map), "keys") => {
                Ok(Value::List(map.into_keys().map(Value::Str).collect()))
            }
            (Value::Dict(map), "values") => Ok(Value::List(map.into_values().collect())),
            (Value::Dict(map), "items") => Ok(Value::List(
                map.into_iter()
                    .map(|(k, v)| Value::List(vec![Value::Str(k), v]))
                    .collect(),
            )),
            (Value::Str(s), "startswith") => match args.first() {
                Some(Value::Str(p)) => Ok(Value::Bool(s.starts_with(p.as_str()))),
                _ => Err(EvalError::Runtime("startswith() expects a string".to_owned())),
            },
            (Value::Str(s), "endswith") => match args.first() {
                Some(Value::Str(p)) => Ok(Value::Bool(s.ends_with(p.as_str()))),
                _ => Err(EvalError::Runtime("endswith() expects a string".to_owned())),
            },
            (Value::Str(s), "lower") => Ok(Value::Str(s.to_lowercase())),
            (Value::Str(s), "upper") => Ok(Value::Str(s.to_uppercase())),
            (Value::Str(s), "strip") => Ok(Value::Str(s.trim().to_owned())),
            (Value::Str(s), "split") => match args.first() {
                None => Ok(Value::List(
                    s.split_whitespace()
                        .map(|p| Value::Str(p.to_owned()))
                        .collect(),
                )),
                Some(Value::Str(sep)) => Ok(Value::List(
                    s.split(sep.as_str())
                        .map(|p| Value::Str(p.to_owned()))
                        .collect(),
                )),
                _ => Err(EvalError::Runtime("split() expects string sep".to_owned())),
            },
            (Value::Str(s), "replace") => match (args.first(), args.get(1)) {
                (Some(Value::Str(old)), Some(Value::Str(new))) => {
                    Ok(Value::Str(s.replace(old.as_str(), new.as_str())))
                }
                _ => Err(EvalError::Runtime(
                    "replace() expects (old, new) strings".to_owned(),
                )),
            },
            (Value::Str(s), "join") => match args.first() {
                Some(Value::List(items)) => {
                    let parts: Vec<String> = items.iter().map(|v| v.to_string()).collect();
                    Ok(Value::Str(parts.join(&s)))
                }
                _ => Err(EvalError::Runtime("join() expects a list".to_owned())),
            },
            (Value::Str(s), "format") => {
                let mut out = s;
                for (k, v) in &kwargs {
                    out = out.replace(&format!("{{{k}}}"), &v.to_string());
                }
                for (idx, v) in args.iter().enumerate() {
                    let numbered = format!("{{{idx}}}");
                    if out.contains(&numbered) {
                        out = out.replace(&numbered, &v.to_string());
                    } else if let Some(pos) = out.find("{}") {
                        out.replace_range(pos..pos + 2, &v.to_string());
                    }
                }
                Ok(Value::Str(out))
            }
            (Value::List(items), "count") => {
                let target = args
                    .first()
                    .ok_or_else(|| EvalError::Runtime("count() expects 1 argument".to_owned()))?;
                let c = items.iter().filter(|x| *x == target).count();
                Ok(Value::Int(c as i64))
            }
            (other, m) => Err(EvalError::Runtime(format!(
                "{} has no method '{m}'",
                other.type_name()
            ))),
        }
    }
}

fn contains(container: &Value, item: &Value) -> Result<bool, EvalError> {
    match container {
        Value::List(list) => Ok(list.contains(item)),
        Value::Dict(map) => match item {
            Value::Str(k) => Ok(map.contains_key(k)),
            _ => Ok(false),
        },
        Value::Str(s) => match item {
            Value::Str(sub) => Ok(s.contains(sub.as_str())),
            _ => Err(EvalError::Runtime(
                "'in <string>' requires string as left operand".to_owned(),
            )),
        },
        other => Err(EvalError::Runtime(format!(
            "argument of type '{}' is not iterable",
            other.type_name()
        ))),
    }
}

fn bind_targets(
    targets: &[String],
    item: Value,
    locals: &mut BTreeMap<String, Value>,
) -> Result<(), EvalError> {
    if targets.len() == 1 {
        locals.insert(targets[0].clone(), item);
        Ok(())
    } else if let Value::List(parts) = item
        && parts.len() == targets.len()
    {
        for (t, v) in targets.iter().zip(parts) {
            locals.insert(t.clone(), v);
        }
        Ok(())
    } else {
        Err(EvalError::Runtime(
            "cannot unpack loop value into target variables".to_owned(),
        ))
    }
}

fn normalize_slice(len: usize, start: Option<i64>, end: Option<i64>) -> (usize, usize) {
    let n = len as i64;
    let s = match start {
        Some(i) if i < 0 => (n + i).clamp(0, n) as usize,
        Some(i) => i.clamp(0, n) as usize,
        None => 0,
    };
    let e = match end {
        Some(i) if i < 0 => (n + i).clamp(0, n) as usize,
        Some(i) => i.clamp(0, n) as usize,
        None => len,
    };
    if e < s { (s, s) } else { (s, e) }
}
