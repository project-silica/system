use devtools::guest::Test;
use std::fs;

const CLEAR: [&str; 3] = ["what was written is what is read", "file-with-a-name", "fscheck"];

fn number(text: &str) -> u64 {
    text.parse().expect("a number of records")
}

fn main() {
    let mut test = Test::begin();
    let disk = test.disk("data");
    let cut = test.boot("cut", &[]).ended();
    let last = number(&cut.last("fscheck: committed {n}")["n"]);

    let sealed = fs::read(&disk).expect("the data disk is read back");
    for clear in CLEAR {
        let found = sealed.windows(clear.len()).any(|part| part == clear.as_bytes());
        assert!(!found, "the data disk holds {clear:?} in the clear");
    }
    test.passed("fs.sealed_at_rest");

    fs::copy(&disk, test.disk("taken")).expect("the data disk is copied");
    test.boot("taken", &[]).ended();
    let left = fs::read(test.disk("taken")).expect("the taken disk is read back");
    assert!(left == sealed, "a machine with another secret changed the volume");
    test.passed("fs.sealed_to_machine");

    let found = number(&test.boot("second", &[]).ended().held["records"]);
    assert!(found > last, "records 0 to {last} were committed, and the next boot found {found}");
    test.passed("fs.power_cut");
}
