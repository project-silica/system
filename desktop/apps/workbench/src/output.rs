use std::mem;

const LINE: usize = 4096;

#[derive(Default)]
pub struct Output {
    streams: [Vec<u8>; 2],
}

fn tell(said: &mut Vec<u8>, line: &mut impl FnMut(&str)) {
    let bytes = mem::take(said);
    let text = String::from_utf8_lossy(&bytes);
    line(text.strip_suffix('\n').unwrap_or(&text));
}

impl Output {
    pub fn take(&mut self, stream: usize, piece: &[u8], mut line: impl FnMut(&str)) {
        let said = &mut self.streams[stream];
        for part in piece.split_inclusive(|&b| b == b'\n').flat_map(|part| part.chunks(LINE)) {
            said.extend_from_slice(part);
            if said.ends_with(b"\n") || said.len() >= LINE {
                tell(said, &mut line);
            }
        }
    }

    fn shown(&self) -> Option<usize> {
        self.streams.iter().rposition(|said| !said.is_empty())
    }

    pub fn unfinished(&self) -> String {
        self.shown().map_or_else(String::new, |stream| String::from_utf8_lossy(&self.streams[stream]).into_owned())
    }

    pub fn answered(&mut self) {
        if let Some(stream) = self.shown() {
            self.streams[stream].clear();
        }
    }

    pub fn end(&mut self, mut line: impl FnMut(usize, &str)) {
        for (stream, said) in self.streams.iter_mut().enumerate().filter(|(_, said)| !said.is_empty()) {
            tell(said, &mut |text| line(stream, text));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(output: &mut Output, stream: usize, piece: &str) -> Vec<String> {
        let mut lines = Vec::new();
        output.take(stream, piece.as_bytes(), |line| lines.push(line.to_string()));
        lines
    }

    fn end(output: &mut Output) -> Vec<(usize, String)> {
        let mut lines = Vec::new();
        output.end(|stream, line| lines.push((stream, line.to_string())));
        lines
    }

    #[test]
    fn a_line_is_whole_however_it_arrives() {
        let mut output = Output::default();
        assert_eq!(take(&mut output, 0, "one\ntw"), ["one"]);
        assert_eq!(output.unfinished(), "tw");
        assert_eq!(take(&mut output, 0, "o\n\nthree"), ["two", ""]);
        assert_eq!(end(&mut output), [(0, "three".to_string())]);
        assert!(output.unfinished().is_empty() && end(&mut output).is_empty());
    }

    #[test]
    fn an_answer_ends_the_question_and_nothing_else() {
        let mut output = Output::default();
        take(&mut output, 0, "half a line");
        take(&mut output, 1, "sure? ");
        assert_eq!(output.unfinished(), "sure? ");
        output.answered();
        assert_eq!(output.unfinished(), "half a line");
        assert_eq!(take(&mut output, 0, ", whole\n"), ["half a line, whole"]);
        output.answered();
        assert!(end(&mut output).is_empty());
    }

    #[test]
    fn a_program_that_ends_no_line_is_shown_in_pieces_of_a_page() {
        let mut output = Output::default();
        let lines = take(&mut output, 0, &"x".repeat(3 * LINE + 5));
        assert_eq!(lines.iter().map(String::len).collect::<Vec<_>>(), [LINE; 3]);
        assert_eq!(output.unfinished(), "xxxxx");
        assert_eq!(take(&mut output, 0, &"y".repeat(LINE))[0].len(), LINE + 5);
    }
}
