use std::path::{Component, Path, PathBuf};

pub fn words(line: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"') | None, '\\') => word.get_or_insert_default().push(chars.next().ok_or("nothing follows the last \\")?),
            (Some(_), c) => word.get_or_insert_default().push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, c) if c.is_whitespace() => words.extend(word.take()),
            (None, c) => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err("a quote is not closed");
    }
    words.extend(word);
    Ok(words)
}

pub fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
    (name.chars().all(plain) && !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit())).then_some((name, value))
}

pub fn resolve(home: &Path, cwd: &Path, path: &str) -> PathBuf {
    let from = match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => home.join(rest.trim_start_matches('/')),
        _ => cwd.join(path),
    };
    let mut out = PathBuf::from("/");
    for part in from.components() {
        match part {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => drop(out.pop()),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_split_as_they_are_quoted() {
        let w = |line| words(line).unwrap();
        assert_eq!(w("  cargo  build --release "), ["cargo", "build", "--release"]);
        assert_eq!(w(r#"a "b  c" 'd "e' "" f\ g"#), ["a", "b  c", "d \"e", "", "f g"]);
        assert_eq!(w(r#"--config "profile.release.strip='symbols'""#), ["--config", "profile.release.strip='symbols'"]);
        assert_eq!(w(r"'\n' x"), [r"\n", "x"]);
        assert_eq!(w("$HOME *.rs a;b|c>d"), ["$HOME", "*.rs", "a;b|c>d"]);
        assert!(w("").is_empty());
        assert!(words("'a").is_err() && words("a\\").is_err());
    }

    #[test]
    fn an_assignment_has_a_name() {
        assert_eq!(assignment("CC=clang -O2"), Some(("CC", "clang -O2")));
        assert_eq!(assignment("A="), Some(("A", "")));
        for not in ["=x", "1A=x", "--config=x", "a.b=c", "plain"] {
            assert_eq!(assignment(not), None);
        }
    }

    #[test]
    fn paths_stay_in_the_tree() {
        let r = |path| resolve(Path::new("/projects"), Path::new("/projects/src/a"), path);
        assert_eq!(r("b.c"), Path::new("/projects/src/a/b.c"));
        assert_eq!(r("../b/./c"), Path::new("/projects/src/b/c"));
        assert_eq!(r("~"), Path::new("/projects"));
        assert_eq!(r("~/x"), Path::new("/projects/x"));
        assert_eq!(r("~x"), Path::new("/projects/src/a/~x"));
        assert_eq!(r("/bundle/bin"), Path::new("/bundle/bin"));
        assert_eq!(r("../../../../.."), Path::new("/"));
    }
}
