//! RFC 8785 canonical JSON for the subset Jekt uses: objects, arrays, strings, booleans, null and **integers**.
//!
//! A number that is not an integer, or whose magnitude passes 2^53 - 1 (so it could not be written the same way by every
//! implementation), is refused: an envelope that needs one is a bug in its sender.

use serde_json::Value;

/// The largest integer magnitude written (2^53 - 1).
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
/// The deepest nesting written.
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonError {
    /// A number with a fraction or an exponent.
    NotAnInteger,
    /// An integer beyond +/- (2^53 - 1).
    IntegerOutOfRange,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
}

impl std::fmt::Display for CanonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CanonError::NotAnInteger => "a number that is not an integer",
            CanonError::IntegerOutOfRange => "an integer beyond 2^53 - 1",
            CanonError::TooDeep => "nesting too deep",
        })
    }
}

impl std::error::Error for CanonError {}

/// The canonical bytes of `value`.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, CanonError> {
    let mut out = Vec::new();
    write_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CanonError> {
    // `depth` is the number of containers around `value`; a container is refused when it would be the 33rd on its path.
    if depth >= MAX_DEPTH && matches!(value, Value::Array(_) | Value::Object(_)) {
        return Err(CanonError::TooDeep);
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE_INTEGER {
                    return Err(CanonError::IntegerOutOfRange);
                }
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INTEGER {
                    return Err(CanonError::IntegerOutOfRange);
                }
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err(CanonError::NotAnInteger);
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // RFC 8785 sorts members by their names as sequences of UTF-16 code units.
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (name, member)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(name, out);
                out.push(b':');
                write_value(member, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    #[test]
    fn thirty_two_containers_are_written_and_a_thirty_third_is_not_even_when_empty() {
        use serde_json::{json, Value};
        let nest = |levels: usize, inner: Value| (0..levels).fold(inner, |v, _| json!([v]));
        assert!(super::canonicalize(&nest(32, json!(1))).is_ok());
        assert!(
            super::canonicalize(&nest(31, json!([]))).is_ok(),
            "32 containers, the innermost empty"
        );
        assert_eq!(
            super::canonicalize(&nest(33, json!(1))),
            Err(super::CanonError::TooDeep)
        );
        assert_eq!(
            super::canonicalize(&nest(32, json!([]))),
            Err(super::CanonError::TooDeep),
            "33 containers, the innermost empty"
        );
        assert_eq!(
            super::canonicalize(&nest(32, json!({}))),
            Err(super::CanonError::TooDeep)
        );
    }

    use super::*;
    use serde_json::json;

    fn canon(v: Value) -> String {
        String::from_utf8(canonicalize(&v).unwrap()).unwrap()
    }

    #[test]
    fn members_are_sorted_and_whitespace_is_gone() {
        assert_eq!(
            canon(json!({"b": 1, "a": [true, null, "x"], "c": {"z": 0, "y": -5}})),
            r#"{"a":[true,null,"x"],"b":1,"c":{"y":-5,"z":0}}"#
        );
    }

    #[test]
    fn names_sort_by_utf16_code_units_not_code_points() {
        // U+FF5E is one unit (0xFF5E); U+10000 is the pair 0xD800 0xDC00. In UTF-16 order the pair sorts first,
        // in code point order U+FF5E would.
        let v = json!({"\u{ff5e}": 1, "\u{10000}": 2});
        assert_eq!(canon(v), "{\"\u{10000}\":2,\"\u{ff5e}\":1}");
    }

    #[test]
    fn strings_escape_only_what_rfc_8785_says() {
        assert_eq!(
            canon(json!("a\"b\\c\n\t\r\u{8}\u{c}\u{1}\u{1f}/\u{e9}\u{7f}")),
            "\"a\\\"b\\\\c\\n\\t\\r\\b\\f\\u0001\\u001f/\u{e9}\u{7f}\""
        );
    }

    #[test]
    fn integers_only_and_within_the_safe_range() {
        assert_eq!(canon(json!(9_007_199_254_740_991u64)), "9007199254740991");
        assert_eq!(canon(json!(-9_007_199_254_740_991i64)), "-9007199254740991");
        assert_eq!(
            canonicalize(&json!(9_007_199_254_740_992u64)),
            Err(CanonError::IntegerOutOfRange)
        );
        assert_eq!(canonicalize(&json!(1.5)), Err(CanonError::NotAnInteger));
        let exp: Value = serde_json::from_str("1e2").unwrap();
        assert_eq!(canonicalize(&exp), Err(CanonError::NotAnInteger));
        let frac: Value = serde_json::from_str("2.0").unwrap();
        assert_eq!(canonicalize(&frac), Err(CanonError::NotAnInteger));
    }

    #[test]
    fn nesting_is_bounded() {
        let mut v = json!(1);
        for _ in 0..40 {
            v = json!([v]);
        }
        assert_eq!(canonicalize(&v), Err(CanonError::TooDeep));
    }
}
