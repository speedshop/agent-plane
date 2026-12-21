use serde_json::{Map as JsonMap, Value as JsonValue};
use std::{cmp::Ordering, collections::BTreeMap, fmt};

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Value {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    Dict(BTreeMap<String, Value>),
}

impl Value {
    pub(super) fn from_json(v: &JsonValue) -> Self {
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
            JsonValue::Object(map) => Self::Dict(
                map.iter()
                    .map(|(k, val)| (k.clone(), Self::from_json(val)))
                    .collect(),
            ),
        }
    }

    pub(super) fn to_json(&self) -> JsonValue {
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

    pub(super) fn is_truthy(&self) -> bool {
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

    pub(super) fn type_name(&self) -> &'static str {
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

    pub(super) fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub(super) fn compare(&self, other: &Self) -> Result<Ordering, String> {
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

    pub(super) fn contains(&self, item: &Self) -> Result<bool, String> {
        match self {
            Self::List(list) => Ok(list.contains(item)),
            Self::Dict(map) => match item {
                Self::Str(k) => Ok(map.contains_key(k)),
                _ => Ok(false),
            },
            Self::Str(s) => match item {
                Self::Str(sub) => Ok(s.contains(sub.as_str())),
                _ => Err("'in <string>' requires string as left operand".to_owned()),
            },
            other => Err(format!(
                "argument of type '{}' is not iterable",
                other.type_name()
            )),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

pub(super) fn normalize_index(len: usize, idx: i64, kind: &str) -> Result<usize, String> {
    let n = len as i64;
    let norm = if idx < 0 { n + idx } else { idx };
    if norm < 0 || norm >= n {
        Err(format!("{kind} index out of range"))
    } else {
        Ok(norm as usize)
    }
}

pub(super) fn normalize_slice(len: usize, start: Option<i64>, end: Option<i64>) -> (usize, usize) {
    let n = len as i64;
    let clamp = |bound: Option<i64>, default: usize| match bound {
        Some(i) if i < 0 => (n + i).clamp(0, n) as usize,
        Some(i) => i.clamp(0, n) as usize,
        None => default,
    };
    let s = clamp(start, 0);
    let e = clamp(end, len);
    if e < s { (s, s) } else { (s, e) }
}
