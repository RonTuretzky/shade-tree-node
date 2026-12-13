//! Console line parsing for the multicell firmware (`src/multicell/console.rs`).

/// The first `N` words of `line` (separated by any run of whitespace) and everything after
/// them: the rest is trimmed at both ends and keeps its inner whitespace as typed, so a value
/// such as a list with spaces after its commas survives. `None` if the line has fewer than
/// `N` words.
pub fn words_then_rest<const N: usize>(line: &str) -> Option<([&str; N], &str)> {
    let mut words = [""; N];
    let mut rest = line.trim_start();
    for word in &mut words {
        if rest.is_empty() {
            return None;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        *word = &rest[..end];
        rest = rest[end..].trim_start();
    }
    Some((words, rest.trim_end()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_line() {
        let (w, v) = words_then_rest::<4>("lane 1 set apn internet").unwrap();
        assert_eq!(w, ["lane", "1", "set", "apn"]);
        assert_eq!(v, "internet");
    }

    #[test]
    fn repeated_whitespace_between_fixed_words() {
        let (w, v) = words_then_rest::<4>("  lane   0\tset    members   a, b,  c  ").unwrap();
        assert_eq!(w, ["lane", "0", "set", "members"]);
        assert_eq!(v, "a, b,  c");
    }

    #[test]
    fn missing_value() {
        let (w, v) = words_then_rest::<4>("lane 0 set apn   ").unwrap();
        assert_eq!(w[3], "apn");
        assert_eq!(v, "");
        assert!(words_then_rest::<4>("lane 0 set").is_none());
        assert!(words_then_rest::<4>("   ").is_none());
    }
}
