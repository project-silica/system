//! Interactive home shell. The boot console's machine-control grants never
//! enter this library. A tab supplies its own terminal and session endpoints.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use silica_idl_rt::Transport;
use silica_protocols::console::terminal;

mod console;
#[cfg(target_os = "silica")]
mod home;

#[derive(Default)]
pub struct Shell {
    cwd: Vec<String>,
}

impl Shell {
    pub fn path(&self) -> String {
        if self.cwd.is_empty() { String::from("~") } else { format!("~/{}", self.cwd.join("/")) }
    }

    pub fn run_line<T: Transport<C>, C: silica_idl_rt::Capability>(&mut self, term: &mut terminal::Client<T, C>, home: u64, session: u64) {
        let Ok(reply) = term.read_line() else { return };
        if reply.busy {
            return;
        }
        let result = parse(reply.line).and_then(|args| {
            #[cfg(target_os = "silica")]
            return self.execute(&args, term, home, session);
            #[cfg(not(target_os = "silica"))]
            {
                let _ = (home, session, args);
                Err::<(), _>("Home unavailable")
            }
        });
        if let Err(msg) = result {
            let _ = term.write(msg);
        }
    }

    #[cfg(any(test, target_os = "silica"))]
    fn resolve(&self, path: &str) -> Result<Vec<String>, &'static str> {
        let mut parts = path.split('/').peekable();
        let mut out = match parts.peek() {
            Some(&"~" | &"") => {
                parts.next();
                Vec::new()
            }
            _ => self.cwd.clone(),
        };
        for part in parts {
            match part {
                "" | "." => {}
                ".." => {
                    out.pop().ok_or("Outside home")?;
                }
                s if s.len() > 255 || s.chars().any(char::is_control) => return Err("Invalid name"),
                s => out.push(String::from(s)),
            }
        }
        Ok(out)
    }
}

fn parse(line: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut quote = None;
    let mut quoted = false;
    let mut word = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => word.push(chars.next().ok_or("Incomplete escape")?),
            c if Some(c) == quote => quote = None,
            '"' | '\'' if quote.is_none() => {
                quoted = true;
                quote = Some(c)
            }
            c if c.is_whitespace() && quote.is_none() => {
                if quoted && word.is_empty() {
                    return Err("Empty name");
                }
                quoted = false;
                if !word.is_empty() {
                    words.push(core::mem::take(&mut word))
                }
            }
            _ => word.push(c),
        }
    }
    if quote.is_some() {
        return Err("Unclosed quote");
    }
    if quoted && word.is_empty() {
        return Err("Empty name");
    }
    if !word.is_empty() {
        words.push(word)
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_stay_beneath_each_tabs_home() {
        let sh = Shell { cwd: alloc::vec!["Documents".into()] };
        assert!(sh.resolve("../../private").is_err());
        assert!(sh.resolve("/../private").is_err());
        assert_eq!(sh.resolve("../Pictures/./A").unwrap(), ["Pictures", "A"]);
        assert_eq!(sh.resolve("~/B").unwrap(), ["B"]);
        assert_eq!(sh.path(), "~/Documents");
        assert_eq!(Shell::default().path(), "~");
    }
    #[test]
    fn filenames_with_spaces_and_quotes() {
        assert_eq!(parse(r#"cp "a b" 'c д'"#).unwrap(), ["cp", "a b", "c д"]);
        assert!(parse("rm \"\" victim").is_err());
        assert!(parse("rm \"oops").is_err());
    }
}
