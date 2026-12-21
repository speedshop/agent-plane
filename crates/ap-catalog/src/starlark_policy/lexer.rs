#[derive(Debug, Clone, PartialEq)]
pub(super) enum TokenKind {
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
pub(super) struct Token {
    pub(super) kind: TokenKind,
    pub(super) line: usize,
}

pub(super) fn tokenize(source: &str) -> Result<Vec<Token>, String> {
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
                    b' ' => indent += 1,
                    b'\t' => indent += 4,
                    _ => break,
                }
                pos += 1;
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
            let next = bytes.get(pos + 1).copied();
            match ch {
                b' ' | b'\t' => pos += 1,
                b'#' => break,
                b'(' | b'[' | b'{' => {
                    paren_depth += 1;
                    let kind = match ch {
                        b'(' => TokenKind::LParen,
                        b'[' => TokenKind::LBracket,
                        _ => TokenKind::LBrace,
                    };
                    tokens.push(Token { kind, line: line_no });
                    pos += 1;
                }
                b')' | b']' | b'}' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    let kind = match ch {
                        b')' => TokenKind::RParen,
                        b']' => TokenKind::RBracket,
                        _ => TokenKind::RBrace,
                    };
                    tokens.push(Token { kind, line: line_no });
                    pos += 1;
                }
                b',' | b':' | b'.' | b'-' | b'*' | b'%' => {
                    let kind = match ch {
                        b',' => TokenKind::Comma,
                        b':' => TokenKind::Colon,
                        b'.' => TokenKind::Dot,
                        b'-' => TokenKind::Minus,
                        b'*' => TokenKind::Star,
                        _ => TokenKind::Percent,
                    };
                    tokens.push(Token { kind, line: line_no });
                    pos += 1;
                }
                b'+' | b'/' | b'=' | b'<' | b'>' => {
                    let (kind, advance) = match (ch, next) {
                        (b'+', Some(b'=')) => (TokenKind::PlusAssign, 2),
                        (b'+', _) => (TokenKind::Plus, 1),
                        (b'/', Some(b'/')) => (TokenKind::SlashSlash, 2),
                        (b'/', _) => (TokenKind::Slash, 1),
                        (b'=', Some(b'=')) => (TokenKind::Eq, 2),
                        (b'=', _) => (TokenKind::Assign, 1),
                        (b'<', Some(b'=')) => (TokenKind::Le, 2),
                        (b'<', _) => (TokenKind::Lt, 1),
                        (b'>', Some(b'=')) => (TokenKind::Ge, 2),
                        _ => (TokenKind::Gt, 1),
                    };
                    tokens.push(Token { kind, line: line_no });
                    pos += advance;
                }
                b'!' => {
                    if next == Some(b'=') {
                        tokens.push(Token {
                            kind: TokenKind::Ne,
                            line: line_no,
                        });
                        pos += 2;
                    } else {
                        return Err(format!("line {line_no}: unexpected '!' (use 'not')"));
                    }
                }
                b'"' | b'\'' => {
                    let s = lex_string(line, bytes, &mut pos, ch, line_no)?;
                    tokens.push(Token {
                        kind: TokenKind::Str(s),
                        line: line_no,
                    });
                }
                b'0'..=b'9' => {
                    let kind = lex_number(line, bytes, &mut pos, line_no)?;
                    tokens.push(Token { kind, line: line_no });
                }
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    let kind = lex_word(line, bytes, &mut pos, line_no)?;
                    tokens.push(Token { kind, line: line_no });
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

fn lex_string(
    line: &str,
    bytes: &[u8],
    pos: &mut usize,
    quote: u8,
    line_no: usize,
) -> Result<String, String> {
    *pos += 1;
    let mut s = String::new();
    while *pos < bytes.len() {
        let c = bytes[*pos];
        if c == b'\\' {
            *pos += 1;
            if *pos >= bytes.len() {
                return Err(format!("line {line_no}: unterminated escape"));
            }
            match bytes[*pos] {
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
            *pos += 1;
        } else if c == quote {
            *pos += 1;
            return Ok(s);
        } else {
            let Some(ch) = line[*pos..].chars().next() else {
                break;
            };
            s.push(ch);
            *pos += ch.len_utf8();
        }
    }
    Err(format!("line {line_no}: unterminated string literal"))
}

fn lex_number(
    line: &str,
    bytes: &[u8],
    pos: &mut usize,
    line_no: usize,
) -> Result<TokenKind, String> {
    let start = *pos;
    let mut is_float = false;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos < bytes.len()
        && bytes[*pos] == b'.'
        && bytes.get(*pos + 1).is_some_and(u8::is_ascii_digit)
    {
        is_float = true;
        *pos += 1;
        while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    let slice = &line[start..*pos];
    if is_float {
        slice
            .parse::<f64>()
            .map(TokenKind::Float)
            .map_err(|_| format!("line {line_no}: invalid float {slice}"))
    } else {
        slice
            .parse::<i64>()
            .map(TokenKind::Int)
            .map_err(|_| format!("line {line_no}: invalid int {slice}"))
    }
}

fn lex_word(
    line: &str,
    bytes: &[u8],
    pos: &mut usize,
    line_no: usize,
) -> Result<TokenKind, String> {
    let start = *pos;
    while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || bytes[*pos] == b'_') {
        *pos += 1;
    }
    let word = &line[start..*pos];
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
    Ok(kind)
}
