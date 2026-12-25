use super::*;

fn d(n: u8) -> [u8; DIGEST] {
    [n; DIGEST]
}

fn sample() -> Vec<u8> {
    build(
        "editor-1.2",
        &[
            ("bin/editor", 5000, d(1)),
            ("share/doc/readme", 10, d(2)),
            ("bin-extra", 1, d(3)),
            ("share/icons/a.png", 7, d(4)),
            ("bin/helper", 9, d(5)),
            ("zz", 0, d(6)),
        ],
    )
    .unwrap()
}

#[test]
fn a_bundle_is_its_tree() {
    let bytes = sample();
    let m = Manifest::parse(&bytes[..]).unwrap();
    assert_eq!((m.name(), m.len(), m.bytes()), ("editor-1.2", 6, 5027));
    assert_eq!(m.id(), digest(&bytes));
    let mut framed = bytes.clone();
    framed.resize(4096, 0);
    assert_eq!(
        (length(&framed), length(&bytes), length(&bytes[..bytes.len() - 1]), length(&[])),
        (Some(bytes.len()), Some(bytes.len()), None, None)
    );
    let names = |dir: Dir| {
        let (mut out, mut cursor) = (Vec::new(), 0);
        while let Some((name, node, after)) = m.next(dir, cursor) {
            out.push((name, matches!(node, Node::Dir(_))));
            cursor = after;
        }
        out
    };
    assert_eq!(names(Dir::ROOT), [("bin", true), ("bin-extra", false), ("share", true), ("zz", false)]);
    let Some(Node::Dir(bin)) = m.lookup(Dir::ROOT, "bin") else { panic!() };
    assert_eq!(names(bin), [("editor", false), ("helper", false)]);
    let Some(Node::Dir(share)) = m.lookup(Dir::ROOT, "share") else { panic!() };
    assert_eq!(names(share), [("doc", true), ("icons", true)]);
    let Some(Node::Dir(icons)) = m.lookup(share, "icons") else { panic!() };
    assert!(matches!(m.lookup(icons, "a.png"), Some(Node::File(_, f)) if f.size == 7 && *f.digest == d(4)));
    assert_eq!(m.lookup(icons, "b.png"), None);
    assert_eq!(m.lookup(Dir::ROOT, "bin/editor"), None);
    assert_eq!(m.lookup(Dir::ROOT, ".."), None);
    for absent in ["", "b", "bin\0editor", "bin-", "share/", "zzz"] {
        assert_eq!(m.lookup(Dir::ROOT, absent), None, "{absent:?}");
    }
    // Only the directories the bundle has are directories: a made-up one
    // names nothing.
    assert!(m.has(Dir::ROOT) && m.has(bin) && m.has(share) && m.has(icons));
    for made_up in [
        Dir { first: 1, depth: 1 },
        Dir { first: 0, depth: 2 },
        Dir { first: 2, depth: 0 },
        Dir { first: 2, depth: 1 },
        Dir { first: 9, depth: 0 },
        Dir { first: 4, depth: 1 },
    ] {
        assert!(!m.has(made_up), "{made_up:?}");
        assert_eq!(m.next(made_up, 0), None);
    }
}

#[test]
fn what_is_not_a_manifest_is_refused() {
    let good = sample();
    assert!(Manifest::parse(&good[..good.len() - 1]).is_err());
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(Manifest::parse(&longer[..]).err(), Some(Invalid::Format));
    for at in 0..20 {
        let mut bad = good.clone();
        bad[at] ^= 0x40;
        assert!(Manifest::parse(&bad[..]).is_err(), "byte {at}");
    }
    for (name, files, why) in [
        ("x", vec![("a", 1, d(1)), ("a", 1, d(1))], Invalid::Order),
        ("x", vec![("a", 1, d(1)), ("a/b", 1, d(1))], Invalid::Order),
        ("x", vec![("a/b", 1, d(1)), ("a", 1, d(1))], Invalid::Order),
        ("x", vec![("../etc", 1, d(1))], Invalid::Name),
        ("x", vec![("a//b", 1, d(1))], Invalid::Name),
        ("x", vec![("/a", 1, d(1))], Invalid::Name),
        ("x", vec![("a/", 1, d(1))], Invalid::Name),
        ("x", vec![("a/./b", 1, d(1))], Invalid::Name),
        ("x", vec![("a\0b", 1, d(1))], Invalid::Name),
        ("a name", vec![("a", 1, d(1))], Invalid::Name),
        ("", vec![("a", 1, d(1))], Invalid::Name),
        ("x", vec![], Invalid::Format),
    ] {
        assert_eq!(build(name, &files).err(), Some(why), "{name:?} {files:?}");
    }
    // Out of order as written (a tool that does not sort).
    let a = build("x", &[("a", 1, d(1))]).unwrap();
    let b = build("x", &[("b", 1, d(1))]).unwrap();
    let mut swapped = a[..16].to_vec();
    swapped.extend_from_slice(&2u32.to_le_bytes());
    swapped.extend_from_slice(&a[20..23]);
    swapped.extend_from_slice(&b[23..]);
    swapped.extend_from_slice(&a[23..]);
    assert_eq!(Manifest::parse(&swapped[..]).err(), Some(Invalid::Order));
}
