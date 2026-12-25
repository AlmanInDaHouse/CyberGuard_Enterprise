//! SPEC-024 install_ac_017, the readings (its Amendment 2026-11-19, point
//! 4, its Amendment 2026-11-19 (second), §1, as its Amendment 2026-12-03, D,
//! reads them) and the mode each host is (that amendment's F and G), over
//! trees built in memory: any SID can own an object here, a second account
//! among them, which an unelevated test cannot make on disk.
#![cfg(windows)]

use cg_setup::custody::model::{
    read, Accounts, Ace, Dacl, Directory, Entry, Link, Owner, Tree, Verdict,
};
use cg_setup::custody::Mode;

const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
/// A second account, `S-1-5-21-1-2-3-1001`.
const OTHER: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xe9, 3, 0, 0,
];

const FILE: u32 = 0x80;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
const P_ID: u64 = 100;
const DATA_ID: u64 = 200;

fn accounts() -> Accounts {
    Accounts::host()
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn ace(sid: &[u8]) -> Ace {
    Ace {
        allow: true,
        plain: true,
        inherit_only: false,
        mask: 0x001f_01ff,
        sid: sid.to_vec(),
    }
}

/// A protected DACL allowing `sids`.
fn closed(sids: &[&[u8]]) -> Dacl {
    Dacl {
        null: false,
        protected: true,
        aces: sids.iter().map(|sid| ace(sid)).collect(),
        text: units("D:P"),
    }
}

fn open_dacl(sids: &[&[u8]]) -> Dacl {
    Dacl {
        protected: false,
        ..closed(sids)
    }
}

fn entry(name: &str, attributes: u32, owner: &[u8], dacl: Dacl) -> Entry {
    Entry {
        name: units(name),
        id: 1000 + u64::from(name.len() as u32) * 7 + u64::from(attributes),
        attributes,
        reparse_tag: 0,
        links: Some(1),
        owner: Owner::Sid(owner.to_vec()),
        dacl: Some(dacl),
        names: None,
    }
}

fn file(name: &str, owner: &[u8]) -> Entry {
    entry(name, FILE, owner, closed(&[&SYSTEM, &ADMINISTRATORS]))
}

fn directory(name: &str, owner: &[u8]) -> Entry {
    entry(name, DIRECTORY, owner, closed(&[&SYSTEM, &ADMINISTRATORS]))
}

/// An entry whose owner Administrators cannot read.
fn unread(mut entry: Entry) -> Entry {
    entry.owner = Owner::NotRead;
    entry.dacl = None;
    entry.links = None;
    entry
}

fn held(id: u64, owner: &[u8], entries: Vec<Entry>) -> Directory {
    Directory {
        id,
        attributes: DIRECTORY,
        reparse_tag: 0,
        owner: Owner::Sid(owner.to_vec()),
        dacl: Some(closed(&[&SYSTEM, &ADMINISTRATORS])),
        case_sensitive: false,
        dacl_writable: true,
        entries: Some(entries),
    }
}

/// A host whose `<P>` and data root SYSTEM owns, `<P>` holding `extra`
/// beside `agent`, and the data root `data`.
fn host(extra: Vec<Entry>, data: Vec<Entry>) -> Tree {
    let mut in_p = vec![directory("agent", &SYSTEM)];
    in_p.extend(extra);
    Tree {
        product_root: Some(held(P_ID, &SYSTEM, in_p)),
        data_root: Some(held(DATA_ID, &SYSTEM, data)),
    }
}

/// An enrolled host's data root: a SYSTEM mark, the service's `logs` and
/// `identity`, and its trust anchor.
fn enrolled() -> Vec<Entry> {
    vec![
        entry(
            "agent.toml",
            FILE,
            &SYSTEM,
            closed(&[&SYSTEM, &ADMINISTRATORS]),
        ),
        file("server-ca.pem", &SYSTEM),
        entry(
            "logs",
            DIRECTORY,
            &SYSTEM,
            closed(&[&SYSTEM, &ADMINISTRATORS]),
        ),
        unread(directory("identity", &SYSTEM)),
    ]
}

fn verdict(reading: &[Verdict], tree_entries: &[Entry], name: &str) -> Verdict {
    let index = tree_entries
        .iter()
        .position(|entry| entry.name == units(name))
        .unwrap_or_else(|| panic!("{name} listed"));
    reading[index]
}

fn data_verdict(tree: &Tree, name: &str) -> Verdict {
    let reading = read(tree, &accounts());
    verdict(
        &reading.data_root,
        tree.data_root.as_ref().unwrap().entries.as_ref().unwrap(),
        name,
    )
}

fn p_verdict(tree: &Tree, name: &str) -> Verdict {
    let reading = read(tree, &accounts());
    verdict(
        &reading.product_root,
        tree.product_root
            .as_ref()
            .unwrap()
            .entries
            .as_ref()
            .unwrap(),
        name,
    )
}

fn mode(tree: &Tree) -> Option<Mode> {
    read(tree, &accounts()).mode
}

/// A `<P>` that does not exist is no mode's (B).
#[test]
fn install_ac_017_readings_no_product_root() {
    let tree = Tree {
        product_root: None,
        data_root: None,
    };
    assert_eq!(mode(&tree), None);
}

/// An enrolled host whose directories SYSTEM owns is `in-place`'s, its
/// `identity` and `logs` the service's, behind a SYSTEM mark.
#[test]
fn install_ac_017_readings_an_enrolled_host() {
    let tree = host(vec![], enrolled());
    let reading = read(&tree, &accounts());
    assert!(reading.mark, "agent.toml of SYSTEM's, protected");
    assert!(!reading.console);
    assert_eq!(reading.mode, Some(Mode::InPlace));
    assert_eq!(data_verdict(&tree, "agent.toml"), Verdict::Agent);
    assert_eq!(data_verdict(&tree, "server-ca.pem"), Verdict::Agent);
    assert_eq!(data_verdict(&tree, "logs"), Verdict::Service);
    assert_eq!(data_verdict(&tree, "identity"), Verdict::Service);
    assert_eq!(p_verdict(&tree, "agent"), Verdict::Agent);
    // An empty `<P>`, or one with no data root, is in-place's too.
    let empty = Tree {
        product_root: Some(held(P_ID, &ADMINISTRATORS, vec![])),
        data_root: None,
    };
    assert_eq!(mode(&empty), Some(Mode::InPlace));
}

/// D: every staging and legacy directory is foreign, whoever owns it and
/// whatever it holds, and `in-place` takes the host.
#[test]
fn install_ac_017_readings_staging_and_legacy_are_foreign() {
    let tree = host(
        vec![
            unread(directory("agent.migrating", &SYSTEM)),
            unread(directory("agent.legacy", &SYSTEM)),
            directory("AGENT.LEGACY.x", &SYSTEM),
        ],
        enrolled(),
    );
    assert_eq!(p_verdict(&tree, "agent.migrating"), Verdict::Foreign);
    assert_eq!(p_verdict(&tree, "agent.legacy"), Verdict::Foreign);
    assert_eq!(mode(&tree), Some(Mode::InPlace));
    let mut data = enrolled();
    data.push(directory("agent.migrating", &SYSTEM));
    data.push(file("migration.json", &SYSTEM));
    data.push(file("migration.json.rewrite-tmp", &SYSTEM));
    let tree = host(vec![], data);
    assert_eq!(data_verdict(&tree, "agent.migrating"), Verdict::Foreign);
    assert_eq!(data_verdict(&tree, "migration.json"), Verdict::Foreign);
    assert_eq!(
        data_verdict(&tree, "migration.json.rewrite-tmp"),
        Verdict::Foreign
    );
}

/// D: an `agent.toml` or `server-ca.pem` another account owns, or whose
/// owner cannot be read, or of another kind, is foreign, and no mark.
#[test]
fn install_ac_017_readings_a_configuration_of_another_account() {
    for planted in [
        file("agent.toml", &OTHER),
        unread(file("agent.toml", &SYSTEM)),
        directory("agent.toml", &SYSTEM),
        entry("agent.toml", FILE | REPARSE, &SYSTEM, closed(&[&SYSTEM])),
    ] {
        let tree = host(vec![], vec![planted.clone()]);
        assert_eq!(
            data_verdict(&tree, "agent.toml"),
            Verdict::Foreign,
            "{planted:?}"
        );
        assert!(!read(&tree, &accounts()).mark, "{planted:?}");
        assert_eq!(mode(&tree), Some(Mode::InPlace));
    }
    let tree = host(vec![], vec![file("server-ca.pem", &OTHER)]);
    assert_eq!(data_verdict(&tree, "server-ca.pem"), Verdict::Foreign);
    // One of Administrators' is the agent's, as an administrator wrote it.
    let tree = host(vec![], vec![file("agent.toml", &ADMINISTRATORS)]);
    assert_eq!(data_verdict(&tree, "agent.toml"), Verdict::Agent);
    // A link count above one keeps the mark.
    let mut linked = file("agent.toml", &SYSTEM);
    linked.links = Some(2);
    assert!(read(&host(vec![], vec![linked]), &accounts()).mark);
    // An unprotected DACL is no mark: `identity` beside it is foreign.
    let mut data = enrolled();
    data[0].dacl = Some(open_dacl(&[&SYSTEM, &ADMINISTRATORS]));
    let tree = host(vec![], data);
    assert!(!read(&tree, &accounts()).mark);
    assert_eq!(data_verdict(&tree, "identity"), Verdict::Foreign);
}

/// G: a `<P>` or data root another account owns is `aside`'s, as is one
/// whose owner cannot be read, that cannot be listed, whose DACL cannot be
/// written, or that is a reparse point or a file.
#[test]
fn install_ac_017_readings_directories_out_of_reach() {
    let mut tree = host(vec![], enrolled());
    tree.product_root.as_mut().unwrap().owner = Owner::Sid(OTHER.to_vec());
    assert_eq!(mode(&tree), Some(Mode::Aside), "a <P> of another account's");
    let mut tree = host(vec![], enrolled());
    tree.data_root.as_mut().unwrap().owner = Owner::Sid(OTHER.to_vec());
    assert_eq!(mode(&tree), Some(Mode::Aside), "a data root of another's");
    let mut tree = host(vec![], enrolled());
    tree.data_root.as_mut().unwrap().owner = Owner::NotRead;
    assert_eq!(mode(&tree), Some(Mode::Aside), "an owner not read");
    let mut tree = host(vec![], enrolled());
    tree.data_root.as_mut().unwrap().entries = None;
    assert_eq!(mode(&tree), Some(Mode::Aside), "not listed");
    let mut tree = host(vec![], enrolled());
    tree.product_root.as_mut().unwrap().dacl_writable = false;
    assert_eq!(mode(&tree), Some(Mode::Aside), "a DACL not writable");
    for attributes in [DIRECTORY | REPARSE, FILE, FILE | REPARSE] {
        let tree = Tree {
            product_root: Some(Directory {
                attributes,
                entries: None,
                ..held(P_ID, &SYSTEM, vec![])
            }),
            data_root: None,
        };
        assert_eq!(mode(&tree), Some(Mode::Aside), "<P> {attributes:#x}");
    }
    // An `agent` that is a file or a reparse point.
    for planted in [
        file("agent", &SYSTEM),
        entry("agent", DIRECTORY | REPARSE, &SYSTEM, closed(&[&SYSTEM])),
    ] {
        let tree = Tree {
            product_root: Some(held(P_ID, &SYSTEM, vec![planted.clone()])),
            data_root: None,
        };
        assert_eq!(p_verdict(&tree, "agent"), Verdict::Foreign);
        assert_eq!(mode(&tree), Some(Mode::Aside), "{planted:?}");
    }
}

/// D: an entry twice, in `<P>` or the data root, whatever the directory's
/// case-sensitive lookup and whether or not it is a product name, is read
/// before any other reading of its name, and makes the host `aside`'s.
#[test]
fn install_ac_017_readings_an_entry_twice() {
    for sensitive in [false, true] {
        let mut tree = host(
            vec![file("note", &SYSTEM), file("NOTE", &SYSTEM)],
            enrolled(),
        );
        tree.product_root.as_mut().unwrap().case_sensitive = sensitive;
        assert_eq!(p_verdict(&tree, "note"), Verdict::Twice);
        assert_eq!(p_verdict(&tree, "NOTE"), Verdict::Twice);
        assert_eq!(p_verdict(&tree, "agent"), Verdict::Agent);
        assert_eq!(mode(&tree), Some(Mode::Aside), "case-sensitive {sensitive}");

        let mut data = enrolled();
        data.push(entry("Agent.toml", FILE, &SYSTEM, closed(&[&SYSTEM])));
        let mut tree = host(vec![], data);
        tree.data_root.as_mut().unwrap().case_sensitive = sensitive;
        assert_eq!(data_verdict(&tree, "agent.toml"), Verdict::Twice);
        assert_eq!(data_verdict(&tree, "Agent.toml"), Verdict::Twice);
        assert!(!read(&tree, &accounts()).mark, "a name twice is no mark");
        assert_eq!(mode(&tree), Some(Mode::Aside));
    }
    // Two `agent`s in `<P>`.
    let tree = host(vec![directory("AGENT", &SYSTEM)], enrolled());
    assert_eq!(p_verdict(&tree, "agent"), Verdict::Twice);
    assert_eq!(mode(&tree), Some(Mode::Aside));
}

/// A console installation's data root, its files owned by SYSTEM, is
/// `aside`'s; a `cert.pem` another account owns is foreign and makes none.
#[test]
fn install_ac_017_readings_a_console_installation() {
    let console = vec![
        file("agent.toml", &OTHER),
        file("server-ca.pem", &OTHER),
        file("cert.pem", &SYSTEM),
        file("key.dat", &SYSTEM),
        file("identity.json", &SYSTEM),
    ];
    let tree = host(vec![], console);
    let reading = read(&tree, &accounts());
    assert!(reading.console);
    assert_eq!(reading.mode, Some(Mode::Aside));
    assert_eq!(data_verdict(&tree, "cert.pem"), Verdict::Agent);

    for planted in [
        file("cert.pem", &OTHER),
        unread(file("key.dat", &SYSTEM)),
        directory("identity.json", &SYSTEM),
    ] {
        let mut data = enrolled();
        data.push(planted.clone());
        let tree = host(vec![], data);
        let reading = read(&tree, &accounts());
        assert!(!reading.console, "{planted:?}");
        assert_eq!(reading.mode, Some(Mode::InPlace), "{planted:?}");
    }
    let mut data = enrolled();
    data.push(file("cert.pem", &OTHER));
    assert_eq!(
        data_verdict(&host(vec![], data), "cert.pem"),
        Verdict::Foreign
    );
}

/// §1's third reading: beside a SYSTEM mark and a `logs` of SYSTEM's, a
/// console name not owned so by SYSTEM with one link is foreign; with one
/// link it makes the data root a console installation's (I's residual).
#[test]
fn install_ac_017_readings_a_console_name_beside_the_service() {
    let mut linked = file("cert.pem", &SYSTEM);
    linked.links = Some(2);
    let mut data = enrolled();
    data.push(linked);
    data.push(file("key.dat", &ADMINISTRATORS));
    let tree = host(vec![], data);
    assert_eq!(data_verdict(&tree, "cert.pem"), Verdict::Foreign);
    assert_eq!(data_verdict(&tree, "key.dat"), Verdict::Foreign);
    assert_eq!(mode(&tree), Some(Mode::InPlace));

    let mut data = enrolled();
    data.push(file("cert.pem", &SYSTEM));
    let tree = host(vec![], data);
    assert!(read(&tree, &accounts()).console);
    assert_eq!(mode(&tree), Some(Mode::Aside));

    // Without the service's `logs`, an Administrators' one counts.
    let mut data = enrolled();
    data.retain(|entry| entry.name != units("logs"));
    data.push(file("key.dat", &ADMINISTRATORS));
    assert!(read(&host(vec![], data), &accounts()).console);
}

/// §1's second reading: `logs` whose DACL admits another account, or that
/// is a file, is foreign.
#[test]
fn install_ac_017_readings_logs() {
    let mut data = enrolled();
    data[2].dacl = Some(closed(&[&SYSTEM, &ADMINISTRATORS, &OTHER]));
    assert_eq!(data_verdict(&host(vec![], data), "logs"), Verdict::Foreign);
    let mut data = enrolled();
    data[2] = file("logs", &SYSTEM);
    assert_eq!(data_verdict(&host(vec![], data), "logs"), Verdict::Foreign);
    let mut data = enrolled();
    data[2] = unread(directory("logs", &SYSTEM));
    assert_eq!(data_verdict(&host(vec![], data), "logs"), Verdict::Foreign);
    // An inherit-only grant acts on nothing the directory is.
    let mut data = enrolled();
    let mut dacl = closed(&[&SYSTEM, &ADMINISTRATORS]);
    dacl.aces.push(Ace {
        inherit_only: true,
        ..ace(&OTHER)
    });
    data[2].dacl = Some(dacl);
    assert_eq!(data_verdict(&host(vec![], data), "logs"), Verdict::Service);
}

/// §1's fifth reading: `identity` without a SYSTEM mark, a purge's leftover,
/// is foreign; beside one it is the service's whether or not its owner can
/// be read, and foreign when another account owns it.
#[test]
fn install_ac_017_readings_identity() {
    let leftover = host(
        vec![],
        vec![
            file("server-ca.pem", &SYSTEM),
            unread(directory("identity", &SYSTEM)),
        ],
    );
    assert_eq!(data_verdict(&leftover, "identity"), Verdict::Foreign);
    assert_eq!(mode(&leftover), Some(Mode::InPlace));
    let mut data = enrolled();
    data[3] = directory("identity", &ADMINISTRATORS);
    assert_eq!(
        data_verdict(&host(vec![], data), "identity"),
        Verdict::Service
    );
    let mut data = enrolled();
    data[3] = directory("identity", &OTHER);
    assert_eq!(
        data_verdict(&host(vec![], data), "identity"),
        Verdict::Foreign
    );
    let mut data = enrolled();
    data[3] = unread(file("identity", &SYSTEM));
    assert_eq!(
        data_verdict(&host(vec![], data), "identity"),
        Verdict::Foreign
    );
    // The mark may be the staged configuration or the temporary.
    let mut data = enrolled();
    data[0] = file("agent.toml.setup", &SYSTEM);
    assert_eq!(
        data_verdict(&host(vec![], data), "identity"),
        Verdict::Service
    );
}

/// §1's sixth reading: the setup's names are foreign unless owned so by
/// SYSTEM or Administrators; the temporary item 2.2 refuses for its links
/// alone stays the agent's.
#[test]
fn install_ac_017_readings_the_setups_names() {
    for name in [
        "agent.toml.setup",
        "server-ca.pem.setup",
        "setup-attempt.json",
        "agent.toml.hygiene-tmp",
    ] {
        let mut data = enrolled();
        data.push(file(name, &ADMINISTRATORS));
        assert_eq!(
            data_verdict(&host(vec![], data), name),
            Verdict::Agent,
            "{name}"
        );
        for planted in [
            file(name, &OTHER),
            unread(file(name, &SYSTEM)),
            directory(name, &SYSTEM),
        ] {
            let mut data = enrolled();
            data.push(planted.clone());
            assert_eq!(
                data_verdict(&host(vec![], data), name),
                Verdict::Foreign,
                "{planted:?}"
            );
        }
    }
    let mut temporary = file("agent.toml.hygiene-tmp", &SYSTEM);
    temporary.links = Some(3);
    temporary.names = Some(vec![Link {
        parent: 9,
        name: units("x"),
    }]);
    let mut data = enrolled();
    data.push(temporary);
    assert_eq!(
        data_verdict(&host(vec![], data), "agent.toml.hygiene-tmp"),
        Verdict::Agent
    );
}

/// The second Amendment 2026-12-25, point 4: `response.json` and its
/// rewrite's temporary are the product's. SYSTEM alone reads them, so that
/// their owner is not read on a host in order: as `identity` is, they are
/// then the agent's beside a SYSTEM mark, and a purge's leftover without one.
#[test]
fn install_ac_017_readings_the_response_channels_files() {
    for name in ["response.json", "response.json.rewrite-tmp"] {
        for kept in [
            unread(file(name, &SYSTEM)),
            file(name, &SYSTEM),
            file(name, &ADMINISTRATORS),
        ] {
            let mut data = enrolled();
            data.push(kept.clone());
            let tree = host(vec![], data);
            assert_eq!(data_verdict(&tree, name), Verdict::Agent, "{kept:?}");
            assert_eq!(mode(&tree), Some(Mode::InPlace), "{kept:?}");
        }
        for planted in [
            file(name, &OTHER),
            directory(name, &SYSTEM),
            unread(directory(name, &SYSTEM)),
            entry(name, FILE | REPARSE, &SYSTEM, closed(&[&SYSTEM])),
        ] {
            let mut data = enrolled();
            data.push(planted.clone());
            assert_eq!(
                data_verdict(&host(vec![], data), name),
                Verdict::Foreign,
                "{planted:?}"
            );
        }
        // Without a mark, what the purge left, or a name another account
        // planted whose owner it hides.
        let leftover = host(vec![], vec![unread(file(name, &SYSTEM))]);
        assert_eq!(data_verdict(&leftover, name), Verdict::Foreign);
        assert_eq!(mode(&leftover), Some(Mode::InPlace));
        // Neither is itself a mark.
        let tree = host(vec![], vec![file(name, &SYSTEM)]);
        assert!(!read(&tree, &accounts()).mark);
    }
}

/// Every other name is foreign, in `<P>` and in the data root, a product
/// name of another place among them.
#[test]
fn install_ac_017_readings_other_names_are_foreign() {
    let mut data = enrolled();
    for name in [
        "cert.pem.next",
        "agent.jsonl",
        "agent",
        "notes.txt",
        "cg-agent.exe",
    ] {
        data.push(file(name, &SYSTEM));
    }
    let tree = host(vec![file("agent.toml", &SYSTEM), file("x", &SYSTEM)], data);
    for name in [
        "cert.pem.next",
        "agent.jsonl",
        "agent",
        "notes.txt",
        "cg-agent.exe",
    ] {
        assert_eq!(data_verdict(&tree, name), Verdict::Foreign, "{name}");
    }
    assert_eq!(p_verdict(&tree, "agent.toml"), Verdict::Foreign);
    assert_eq!(p_verdict(&tree, "x"), Verdict::Foreign);
    assert_eq!(mode(&tree), Some(Mode::InPlace));
}

/// Point 3: `identity` and `logs` in any case of their ASCII letters, in a
/// data root whose case-sensitive lookup is on too.
#[test]
fn install_ac_017_readings_service_names_in_any_case() {
    for sensitive in [false, true] {
        let mut data = enrolled();
        data[2].name = units("LOGS");
        data[3].name = units("Identity");
        let mut tree = host(vec![], data);
        tree.data_root.as_mut().unwrap().case_sensitive = sensitive;
        assert_eq!(data_verdict(&tree, "LOGS"), Verdict::Service, "{sensitive}");
        assert_eq!(
            data_verdict(&tree, "Identity"),
            Verdict::Service,
            "{sensitive}"
        );
        // The service's `logs` of SYSTEM's keeps a console name foreign.
        let mut data = enrolled();
        data[2].name = units("Logs");
        let mut linked = file("cert.pem", &SYSTEM);
        linked.links = Some(2);
        data.push(linked);
        let mut tree = host(vec![], data);
        tree.data_root.as_mut().unwrap().case_sensitive = sensitive;
        assert!(!read(&tree, &accounts()).console, "{sensitive}");
    }
}

/// The readings' other edges: a trust anchor whose owner cannot be read or
/// of another kind; an Administrators' `agent.toml` is the agent's and no
/// mark; the temporary of SYSTEM's, protected, is one; an `identity` or
/// `logs` that is a reparse point is foreign; a data root whose DACL cannot
/// be written is `aside`'s.
#[test]
fn install_ac_017_readings_edges() {
    for planted in [
        unread(file("server-ca.pem", &SYSTEM)),
        directory("server-ca.pem", &SYSTEM),
    ] {
        let tree = host(vec![], vec![planted.clone()]);
        assert_eq!(
            data_verdict(&tree, "server-ca.pem"),
            Verdict::Foreign,
            "{planted:?}"
        );
    }
    let tree = host(vec![], vec![file("agent.toml", &ADMINISTRATORS)]);
    assert!(
        !read(&tree, &accounts()).mark,
        "an Administrators' agent.toml is no mark"
    );
    let tree = host(
        vec![],
        vec![
            file("agent.toml.hygiene-tmp", &SYSTEM),
            unread(directory("identity", &SYSTEM)),
        ],
    );
    assert!(read(&tree, &accounts()).mark, "the temporary of SYSTEM's");
    assert_eq!(data_verdict(&tree, "identity"), Verdict::Service);
    let mut data = enrolled();
    data[2] = entry("logs", DIRECTORY | REPARSE, &SYSTEM, closed(&[&SYSTEM]));
    data[3] = entry("identity", DIRECTORY | REPARSE, &SYSTEM, closed(&[&SYSTEM]));
    let tree = host(vec![], data);
    assert_eq!(data_verdict(&tree, "logs"), Verdict::Foreign);
    assert_eq!(data_verdict(&tree, "identity"), Verdict::Foreign);
    let mut tree = host(vec![], enrolled());
    tree.data_root.as_mut().unwrap().dacl_writable = false;
    assert_eq!(mode(&tree), Some(Mode::Aside));
}
