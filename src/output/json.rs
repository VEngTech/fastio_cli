#![allow(clippy::missing_errors_doc)]

/// JSON output formatter.
///
/// Pretty-prints JSON values to stdout.
use std::fmt::Write as _;
use std::io::{self, Write};

use serde_json::Value;

/// Render a JSON value to stdout with pretty formatting.
pub fn render(value: &Value) -> Result<(), io::Error> {
    let output = serde_json::to_string_pretty(value)
        .map_err(|e| io::Error::other(format!("JSON serialization error: {e}")))?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", escape_hidden(&output))
}

/// One JSON value as a single line, for JSON Lines output.
#[must_use]
pub fn to_line(value: &Value) -> String {
    escape_hidden(&value.to_string())
}

/// Write the characters of serialized JSON that a terminal may act on or hide
/// as `\uXXXX`: DEL, C1 controls, bidi and zero-width marks, and the line
/// separators some readers split on.
///
/// Serialized JSON can hold these only inside strings, where the escape means
/// the same character, so the parsed value is unchanged.
#[must_use]
pub fn escape_hidden(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        let hidden = super::markdown::is_stripped_char(c)
            || matches!(
                c,
                '\u{7f}' | '\u{61c}' | '\u{2028}' | '\u{2029}' | '\u{2060}'
            );
        if hidden {
            // Every character matched above fits in four hex digits.
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{escape_hidden, to_line};
    use serde_json::{Value, json};

    #[test]
    fn hidden_characters_are_escaped_and_the_value_is_unchanged() {
        let hidden = [
            '\u{7f}', '\u{80}', '\u{85}', '\u{9b}', '\u{9f}', '\u{61c}', '\u{200b}', '\u{200d}',
            '\u{202e}', '\u{2028}', '\u{2029}', '\u{2060}', '\u{2066}', '\u{feff}',
        ];
        let text: String = hidden.iter().collect();
        let value = json!({"name": format!("a{text}b\u{1b}\n"), text.clone(): 1});
        for encoded in [
            to_line(&value),
            escape_hidden(&serde_json::to_string_pretty(&value).unwrap()),
        ] {
            assert!(!encoded.contains(hidden), "{encoded:?}");
            assert!(encoded.contains("\\u009b") && encoded.contains("\\u202e"));
            assert_eq!(serde_json::from_str::<Value>(&encoded).unwrap(), value);
        }
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        let value = json!({"name": "naïve 日本 🎄 \"q\" \\"});
        assert_eq!(to_line(&value), value.to_string());
    }
}
