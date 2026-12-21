use super::builtins::{call_builtin, call_method};
use super::parser::{BinOp, Expr, FuncDef, LogicOp, Stmt, UnaryOp};
use super::value::{Value, normalize_index, normalize_slice};
use std::collections::BTreeMap;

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

pub(super) enum EvalError {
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

pub(super) struct Evaluator {
    globals: BTreeMap<String, Value>,
    pub(super) functions: BTreeMap<String, FuncDef>,
    steps: usize,
    depth: usize,
}

impl Evaluator {
    pub(super) fn new() -> Self {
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

    pub(super) fn exec_module(&mut self, stmts: &[Stmt]) -> Result<(), String> {
        let mut locals = BTreeMap::new();
        for stmt in stmts {
            match stmt {
                Stmt::Def(def) => {
                    self.functions.insert(def.name.clone(), def.clone());
                }
                _ => match self.exec_stmt(stmt, &mut locals) {
                    Ok(ControlFlow::None) => {}
                    Ok(_) => {
                        return Err(
                            "unexpected return/break/continue at module top level".to_owned()
                        );
                    }
                    Err(EvalError::Fail { message, .. }) | Err(EvalError::Runtime(message)) => {
                        return Err(message);
                    }
                },
            }
        }
        self.globals.extend(locals);
        Ok(())
    }

    pub(super) fn call_user_func(
        &mut self,
        func: &FuncDef,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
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
                let combined = eval_binary(BinOp::Add, lhs, rhs)?;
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
                        let norm = normalize_index(list.len(), i, "list")
                            .map_err(EvalError::Runtime)?;
                        list[norm] = val;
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
                    let evaluated: Vec<Value> = args
                        .iter()
                        .map(|a| self.eval_expr(a, locals))
                        .collect::<Result<_, _>>()?;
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

    fn eval_slice_bound(
        &mut self,
        bound: Option<&Expr>,
        locals: &BTreeMap<String, Value>,
    ) -> Result<Option<i64>, EvalError> {
        match bound {
            Some(e) => match self.eval_expr(e, locals)? {
                Value::Int(i) => Ok(Some(i)),
                Value::None => Ok(None),
                other => Err(EvalError::Runtime(format!(
                    "slice index must be int, got {}",
                    other.type_name()
                ))),
            },
            None => Ok(None),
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
                if let Some(v) = locals.get(name).or_else(|| self.globals.get(name)) {
                    Ok(v.clone())
                } else if FORBIDDEN_IDENTIFIERS.contains(&name.as_str()) {
                    Err(EvalError::Runtime(format!(
                        "'{name}' is forbidden in hermetic Starlark sandbox"
                    )))
                } else {
                    Err(EvalError::Runtime(format!("undefined identifier '{name}'")))
                }
            }
            Expr::List(items) => items
                .iter()
                .map(|item| self.eval_expr(item, locals))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::List),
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
                    map.insert(key, self.eval_expr(v, locals)?);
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
            Expr::Logic { op, left, right } => {
                let l = self.eval_expr(left, locals)?;
                match op {
                    LogicOp::And if !l.is_truthy() => Ok(l),
                    LogicOp::Or if l.is_truthy() => Ok(l),
                    LogicOp::And | LogicOp::Or => self.eval_expr(right, locals),
                }
            }
            Expr::Binary { op, left, right } => {
                let l = self.eval_expr(left, locals)?;
                let r = self.eval_expr(right, locals)?;
                eval_binary(*op, l, r)
            }
            Expr::Conditional {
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
                        let norm = normalize_index(list.len(), i, "list")
                            .map_err(EvalError::Runtime)?;
                        Ok(list[norm].clone())
                    }
                    (Value::Str(s), Value::Int(i)) => {
                        let chars: Vec<char> = s.chars().collect();
                        let norm = normalize_index(chars.len(), i, "string")
                            .map_err(EvalError::Runtime)?;
                        Ok(Value::Str(chars[norm].to_string()))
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
                let start_i = self.eval_slice_bound(start.as_deref(), locals)?;
                let end_i = self.eval_slice_bound(end.as_deref(), locals)?;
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
                    Value::Dict(map) => map.get(name).cloned().ok_or_else(|| {
                        EvalError::Runtime(format!("dict has no attribute '{name}'"))
                    }),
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
                let eval_args: Vec<Value> = args
                    .iter()
                    .map(|a| self.eval_expr(a, locals))
                    .collect::<Result<_, _>>()?;
                let mut eval_kwargs = BTreeMap::new();
                for (k, v) in kwargs {
                    eval_kwargs.insert(k.clone(), self.eval_expr(v, locals)?);
                }

                match callee.as_ref() {
                    Expr::Var(name) => self.call_function(name, eval_args, eval_kwargs),
                    Expr::Attr { object, name } => {
                        let obj = self.eval_expr(object, locals)?;
                        call_method(obj, name, eval_args, eval_kwargs)
                    }
                    _ => Err(EvalError::Runtime("expression is not callable".to_owned())),
                }
            }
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
        call_builtin(name, args, kwargs)
    }
}

fn eval_binary(op: BinOp, left: Value, right: Value) -> Result<Value, EvalError> {
    match op {
        BinOp::Eq => Ok(Value::Bool(left == right)),
        BinOp::Ne => Ok(Value::Bool(left != right)),
        BinOp::Lt => Ok(Value::Bool(
            left.compare(&right).map_err(EvalError::Runtime)?.is_lt(),
        )),
        BinOp::Le => Ok(Value::Bool(
            left.compare(&right).map_err(EvalError::Runtime)?.is_le(),
        )),
        BinOp::Gt => Ok(Value::Bool(
            left.compare(&right).map_err(EvalError::Runtime)?.is_gt(),
        )),
        BinOp::Ge => Ok(Value::Bool(
            left.compare(&right).map_err(EvalError::Runtime)?.is_ge(),
        )),
        BinOp::In => Ok(Value::Bool(
            right.contains(&left).map_err(EvalError::Runtime)?,
        )),
        BinOp::NotIn => Ok(Value::Bool(
            !right.contains(&left).map_err(EvalError::Runtime)?,
        )),
        BinOp::Add => match (left, right) {
            (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.saturating_add(b))),
            (Value::Str(a), Value::Str(b)) => Ok(Value::Str(format!("{a}{b}"))),
            (Value::List(mut a), Value::List(b)) => {
                a.extend(b);
                Ok(Value::List(a))
            }
            (a, b) => match (a.as_f64(), b.as_f64()) {
                (Some(af), Some(bf)) => Ok(Value::Float(af + bf)),
                _ => Err(EvalError::Runtime(format!(
                    "cannot add {} and {}",
                    a.type_name(),
                    b.type_name()
                ))),
            },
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
            (Some(_), Some(0.0)) => Err(EvalError::Runtime("division by zero".to_owned())),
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
            (Value::Int(_), Value::Int(0)) => Err(EvalError::Runtime("modulo by zero".to_owned())),
            (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.rem_euclid(b))),
            _ => Err(EvalError::Runtime("invalid operands for %".to_owned())),
        },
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
