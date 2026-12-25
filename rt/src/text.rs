use alloc::borrow::Cow;
use alloc::string::String;

pub fn printable(text: &str) -> Cow<'_, str> {
    let unsafe_at = |i: usize, c: char| c.is_control() && c != '\n' && c != '\t' && !(c == '\r' && text[i + 1..].starts_with('\n'));
    if !text.char_indices().any(|(i, c)| unsafe_at(i, c)) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.char_indices().map(|(i, c)| if unsafe_at(i, c) { '?' } else { c }).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn escapes_carriage_returns_and_c1_controls_are_shown_not_obeyed() {
        assert_eq!(printable("plain text\twith tabs\n"), "plain text\twith tabs\n");
        assert!(matches!(printable("plain"), alloc::borrow::Cow::Borrowed(_)));
        assert_eq!(printable("\x1b[31mred\x1b[0m"), "?[31mred?[0m");
        assert_eq!(printable("ok\x1b[2J\x1b[H"), "ok?[2J?[H");
        assert_eq!(printable("\x1b]0;owned\x07"), "?]0;owned?");
        assert_eq!(printable("real line\rforged line"), "real line?forged line");
        assert_eq!(printable("line\r\nnext\r\n"), "line\r\nnext\r\n");
        assert_eq!(printable("a\r\rb\r"), "a??b?");
        assert_eq!(printable("\u{9b}31m\u{7f}"), "?31m?");
        assert_eq!(printable("é ü 漢"), "é ü 漢");
    }
}
