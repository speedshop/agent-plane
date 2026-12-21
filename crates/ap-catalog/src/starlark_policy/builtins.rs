use super::eval::EvalError;
use super::value::Value;
use std::collections::BTreeMap;

pub(super) fn call_builtin(
    name: &str,
    args: Vec<Value>,
    kwargs: BTreeMap<String, Value>,
) -> Result<Value, EvalError> {
    match name {
        "fail" => {
            let field = kwargs
                .get("attr")
                .or_else(|| kwargs.get("field"))
                .map(ToString::to_string);
            let message = if args.is_empty() {
                "policy rule failed".to_owned()
            } else {
                args.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            Err(EvalError::Fail { message, field })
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
        "any" | "all" => {
            let items = match args.first() {
                Some(Value::List(v)) => v,
                _ => return Err(EvalError::Runtime(format!("{name}() expects a list"))),
            };
            let res = if name == "any" {
                items.iter().any(Value::is_truthy)
            } else {
                items.iter().all(Value::is_truthy)
            };
            Ok(Value::Bool(res))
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
            let reverse = kwargs.get("reverse").is_some_and(Value::is_truthy);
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
            let items = if args.len() == 1 {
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
            let mut iter = items.into_iter();
            let mut best = iter
                .next()
                .ok_or_else(|| EvalError::Runtime(format!("{name}() arg is empty")))?;
            for item in iter {
                let ord = item.compare(&best).map_err(EvalError::Runtime)?;
                if (want_max && ord.is_gt()) || (!want_max && ord.is_lt()) {
                    best = item;
                }
            }
            Ok(best)
        }
        "str" => Ok(Value::Str(
            args.first().map(ToString::to_string).unwrap_or_default(),
        )),
        "bool" => Ok(Value::Bool(args.first().is_some_and(Value::is_truthy))),
        "int" => match args.first() {
            Some(Value::Int(i)) => Ok(Value::Int(*i)),
            Some(Value::Float(f)) => Ok(Value::Int(*f as i64)),
            Some(Value::Bool(b)) => Ok(Value::Int(i64::from(*b))),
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

pub(super) fn call_method(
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
        (Value::Dict(map), "keys") => Ok(Value::List(map.into_keys().map(Value::Str).collect())),
        (Value::Dict(map), "values") => Ok(Value::List(map.into_values().collect())),
        (Value::Dict(map), "items") => Ok(Value::List(
            map.into_iter()
                .map(|(k, v)| Value::List(vec![Value::Str(k), v]))
                .collect(),
        )),
        (Value::Str(s), "startswith") => match args.first() {
            Some(Value::Str(p)) => Ok(Value::Bool(s.starts_with(p.as_str()))),
            _ => Err(EvalError::Runtime(
                "startswith() expects a string".to_owned(),
            )),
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
                let parts: Vec<String> = items.iter().map(ToString::to_string).collect();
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
