//! Record Explorer and safe data operations on registered connections.

pub mod operations;
pub mod records;

use serde_json::Value;

/// Upper bound on one text value bound into a statement.
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;

/// JSON input value → text bound as a parameter and cast to `data_type` by the server.
/// `null` → SQL NULL. Arrays and objects are accepted for json/jsonb columns only.
pub fn value_to_text(value: &Value, data_type: &str) -> Result<Option<String>, &'static str> {
    let text: Option<String> = match value {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(_) | Value::Object(_) => {
            if data_type == "json" || data_type == "jsonb" {
                Some(value.to_string())
            } else {
                return Err("arrays and objects are accepted for json and jsonb columns only");
            }
        }
    };
    if text.as_ref().is_some_and(|t| t.len() > MAX_VALUE_BYTES) {
        return Err("value larger than 1 MiB");
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn converts_scalars_and_guards_structures() {
        assert_eq!(value_to_text(&json!(null), "text"), Ok(None));
        assert_eq!(
            value_to_text(&json!(12.5), "numeric(10,2)"),
            Ok(Some("12.5".into()))
        );
        assert_eq!(
            value_to_text(&json!(true), "boolean"),
            Ok(Some("true".into()))
        );
        assert_eq!(
            value_to_text(&json!({"a":1}), "jsonb"),
            Ok(Some("{\"a\":1}".into()))
        );
        assert!(value_to_text(&json!([1, 2]), "integer[]").is_err());
    }
}
