use std::path::{Path, PathBuf};

pub const HOME: &str = "/projects";
pub const DOWNLOADS: &str = "/downloads";
pub const SDK: &str = "/bundle";
pub const CERTS: &str = "/certs";
pub const CARGO_HOME: &str = "/projects/.cargo";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Change,
    Run,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Grants {
    pub start_in: PathBuf,
    pub dirs: Vec<(PathBuf, Access)>,
    pub network: bool,
}

pub fn of(program: &Path, cwd: &Path) -> Grants {
    let cargo = program == Path::new(SDK).join("bin/cargo");
    let network = cargo || !program.starts_with(SDK);
    let mut dirs = vec![(PathBuf::from(SDK), Access::Run)];
    let own = [HOME, DOWNLOADS].iter().any(|own| cwd.starts_with(own));
    if own {
        dirs.push((cwd.to_path_buf(), Access::Change));
    }
    let start_in = if own || cwd.starts_with(SDK) { cwd } else { Path::new(SDK) };
    if cargo && !Path::new(CARGO_HOME).starts_with(cwd) {
        dirs.push((PathBuf::from(CARGO_HOME), Access::Change));
    }
    if network {
        dirs.push((PathBuf::from(CERTS), Access::Read));
    }
    Grants { start_in: start_in.to_path_buf(), dirs, network }
}

#[cfg(test)]
mod tests {
    use super::Access::{Change, Read, Run};
    use super::*;

    fn dirs(program: &str, cwd: &str) -> (Vec<(String, Access)>, bool) {
        let g = of(Path::new(program), Path::new(cwd));
        (g.dirs.into_iter().map(|(p, a)| (p.display().to_string(), a)).collect(), g.network)
    }
    fn are(want: &[(&str, Access)]) -> Vec<(String, Access)> {
        want.iter().map(|(p, a)| (p.to_string(), *a)).collect()
    }

    #[test]
    fn a_program_has_the_folder_it_is_started_in_and_no_other_of_the_users() {
        let own = are(&[("/bundle", Run), ("/projects/a", Change), ("/certs", Read)]);
        assert_eq!(dirs("/projects/a/target/debug/a", "/projects/a"), (own, true));
        let compiler = are(&[("/bundle", Run), ("/projects/a", Change)]);
        assert_eq!(dirs("/bundle/bin/rustc", "/projects/a"), (compiler, false));
        let cargo = are(&[("/bundle", Run), ("/projects/a", Change), ("/projects/.cargo", Change), ("/certs", Read)]);
        assert_eq!(dirs("/bundle/bin/cargo", "/projects/a"), (cargo, true));
        let download = are(&[("/bundle", Run), ("/downloads/x", Change)]);
        assert_eq!(dirs("/bundle/bin/clang", "/downloads/x"), (download, false));
    }

    #[test]
    fn a_program_starts_where_the_person_is_if_it_has_that_folder() {
        let start = |cwd: &str| of(Path::new("/bundle/bin/clang"), Path::new(cwd)).start_in.display().to_string();
        for cwd in ["/projects", "/projects/a", "/downloads", "/downloads/x", "/bundle/lib"] {
            assert_eq!(start(cwd), cwd);
        }
        for cwd in ["/", "/certs", "/projects-of-another"] {
            assert_eq!(start(cwd), "/bundle");
        }
    }

    #[test]
    fn outside_home_there_is_nothing_to_change() {
        for cwd in ["/", "/bundle/lib", "/projects-of-another"] {
            assert_eq!(dirs("/bundle/bin/clang", cwd).0, are(&[("/bundle", Run)]));
        }
        assert_eq!(dirs("/bundle/bin/cargo", "/projects").0, are(&[("/bundle", Run), ("/projects", Change), ("/certs", Read)]));
        assert_eq!(dirs("/bundle/bin/cargo", "/projects/.cargo").0.len(), 3);
    }
}
