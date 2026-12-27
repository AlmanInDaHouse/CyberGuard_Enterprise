//! SPEC-037 response_ac_006 (an isolated host) [R]: these tests cut the
//! network of the host they run on, so they build only with the test-only
//! `response-tests` feature and act only on a disposable GitHub-hosted runner,
//! where another process lifts what they did 60 seconds later whatever they do
//! (`response_runner`). They run one at a time.
//!
//! Before: another process holds an open TCP connection to an outside host.
//! After an isolation whose server is an outside host and whose executable is
//! this test's: that connection passes no more bytes; another process opens no
//! TCP connection and gets no answer over UDP or ICMP; this executable reaches
//! the server's port and no other port or host; loopback works. After a
//! release all of it works, and no filter, sublayer or provider of the
//! product's is left. A transaction made to fail half-way leaves none.
//!
//! These isolations are the filters alone, without WSL's part (Amendment
//! 2026-12-26): what they do to a machine of WSL's is what the filters cut.
//!
//! No machine outside connects to a hosted runner, so what an isolation does
//! to a connection another machine opens is E15's.
#![cfg(windows)]

mod common;
mod response_runner;
mod scm;

use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
use std::time::Duration;

use cg_agent::response::acts::InstalledActs;
use cg_agent::response::filters::{self, OwnAddresses, Part};
use cg_agent::response::{adapters, wfp, Acts, Filters, Plan};
use response_runner::*;
use windows_sys::Win32::Foundation::FWP_E_ALREADY_EXISTS;

/// The outside host an isolation permits; it answers plain HTTP too, on a
/// connection it keeps.
const SERVER: &str = "github.com";
/// Another outside host.
const OTHER: &str = "www.microsoft.com";
/// A resolver outside that is not this host's.
const OUTSIDE_RESOLVER: &str = "1.1.1.1:53";
/// The one with the name of the container the job made, in a machine of its own
/// whose hardware address is outside Hyper-V's range.
const OTHER_GUEST: &str = "CG_RESPONSE_TESTS_OTHER_GUEST";

#[test]
#[ignore = "a helper process of these tests, not a test"]
fn helper_process() {
    response_runner::helper_process();
}

/// An IPv4 address of `host`: a hosted runner has no IPv6 outside.
fn resolved(host: &str, port: u16) -> SocketAddr {
    (host, port)
        .to_socket_addrs()
        .expect("resolve an outside host")
        .find(SocketAddr::is_ipv4)
        .expect("an IPv4 address")
}

fn whole_plan() -> Plan {
    Plan {
        server: vec![resolved(SERVER, 443)],
        resolvers: InstalledActs::new().resolvers(),
    }
}

/// The first by its name, so that it runs first: the process that bounds
/// every other test here does bound them.
#[test]
fn response_ac_006_0_the_watchdog_lifts_what_a_test_leaves() {
    let mut isolation = Isolation::bounded(Duration::from_secs(8));
    let acts = InstalledActs::new();
    acts.isolate(&whole_plan()).expect("isolate");
    assert_eq!(acts.filters(), Filters::Whole);
    assert!(
        isolation.watchdog_acted(Duration::from_secs(30)),
        "the watchdog acted"
    );
    assert_nothing_is_left("the watchdog removed everything");
}

#[test]
fn response_ac_006_an_isolated_host_reaches_its_server_alone() {
    let server = resolved(SERVER, 443);
    let same_host = resolved(SERVER, 80);
    let elsewhere = resolved(OTHER, 443);
    let outside_resolver: SocketAddr = OUTSIDE_RESOLVER.parse().expect("an address");
    let acts = InstalledActs::new();
    let resolvers = acts.resolvers();
    note("the host's resolvers", &resolvers);
    let own_resolver = resolvers
        .iter()
        .find(|address| address.is_ipv4() && !address.is_loopback())
        .map(|address| SocketAddr::new(*address, 53))
        .expect("the host has a resolver");
    assert_ne!(own_resolver, outside_resolver);
    assert_eq!(acts.is_behind(server), Some(false));
    let (v4, v6) = (loopback("127.0.0.1:0"), loopback("[::1]:0"));
    let mut other = OtherProgram::start();

    // Before: all of it works, so that what stops is the isolation's doing.
    assert!(other.opens(same_host));
    for _ in 0..2 {
        assert!(other.is_answered(SERVER), "the kept connection answers");
    }
    for to in [server, elsewhere, v4, v6] {
        assert!(other.connects(to), "before: {to}");
        assert!(connects(to), "before: {to}");
    }
    assert!(connects(same_host));
    assert!(other.resolves_at(outside_resolver));
    assert!(other.resolves_at(own_resolver));
    // A cloud may let no echo out: then its silence below says nothing, and
    // the evidence shows it.
    let echoed = echoes(outside_resolver.ip());
    note("an echo from outside before the isolation", echoed);
    assert!(echoes(IpAddr::from([127, 0, 0, 1])));

    let isolation = Isolation::allowed();
    let plan = Plan {
        server: vec![server],
        resolvers,
    };
    acts.isolate(&plan).expect("isolate");
    assert_eq!(acts.filters(), Filters::Whole);

    // The open connection.
    assert!(!other.is_answered(SERVER), "the open connection is cut");
    // Another program.
    assert!(!other.connects(server), "the server is the agent's alone");
    assert!(!other.connects(elsewhere));
    assert!(!other.resolves_at(outside_resolver));
    assert!(!echoes(outside_resolver.ip()));
    // The agent's.
    assert!(connects(server), "the agent reaches its server");
    assert!(!connects(same_host), "and no other port of it");
    assert!(!connects(elsewhere), "and no other host");
    // What everyone keeps.
    for to in [v4, v6] {
        assert!(other.connects(to), "loopback: {to}");
        assert!(connects(to), "loopback: {to}");
    }
    assert!(other.resolves_at(own_resolver), "the host's own resolver");
    note("isolated for", isolation.elapsed());
    assert_eq!(acts.filters(), Filters::Whole, "all of it was isolated");

    acts.release().expect("release");
    assert_eq!(acts.filters(), Filters::None);
    assert_nothing_is_left("after the release");
    for to in [server, same_host, elsewhere, v4, v6] {
        assert!(other.connects(to), "after: {to}");
        assert!(connects(to), "after: {to}");
    }
    assert!(other.resolves_at(outside_resolver));
    assert_eq!(echoes(outside_resolver.ip()), echoed);
}

/// A machine behind this host's own address translation, a WSL 2 distribution
/// the job makes: its traffic is no program's of the host, and the layers of
/// the connections and of the forwarding let it through.
#[test]
fn response_ac_006_a_machine_behind_the_host_is_cut() {
    let name = std::env::var(GUEST).expect("the name of a WSL 2 distribution");
    let elsewhere = resolved(OTHER, 80);
    let reaches = |when: &str| {
        let output = std::process::Command::new("wsl.exe")
            .args(["-d", &name, "-e", "nc", "-z", "-w", "5"])
            .args([elsewhere.ip().to_string(), elsewhere.port().to_string()])
            .output()
            .expect("run a program of the machine's");
        note(&format!("a machine behind the host, {when}"), &output);
        output.status.success()
    };
    let acts = InstalledActs::new();
    // Resolved once: a second answer may give another of its addresses.
    let plan = whole_plan();
    assert!(reaches("before"));
    let _isolation = Isolation::allowed();
    acts.isolate(&plan).expect("isolate");
    assert!(!reaches("isolated"));
    assert!(connects(plan.server[0]), "the agent goes on");
    acts.release().expect("release");
    assert!(reaches("after"));
}

/// The same for a machine whose hardware address someone set by hand: what is
/// of the range then is the host's own adapter toward it.
#[test]
fn response_ac_006_a_machine_with_an_address_of_its_own_is_cut() {
    let name = std::env::var(OTHER_GUEST).expect("the name of a container");
    // What makes it another machine than the one above, and this host one whose
    // own cards are not of the range.
    let shown = std::process::Command::new("docker.exe")
        .args(["exec", &name, "ipconfig.exe", "/all"])
        .output()
        .expect("read the machine's adapter");
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(shown.contains("02-11-22-33-44-55"), "{shown}");
    assert_eq!(adapters::own_addresses(), OwnAddresses::Outside);
    let to = format!("http://{}/", resolved(OTHER, 80).ip());
    let reaches = |when: &str| {
        let output = std::process::Command::new("docker.exe")
            .args(["exec", &name, "curl.exe", "-s", "-o", "NUL", "-m", "5", &to])
            .output()
            .expect("run a program of the machine's");
        note(
            &format!("a machine with an address of its own, {when}"),
            &output,
        );
        output.status.success()
    };
    let acts = InstalledActs::new();
    let plan = whole_plan();
    assert!(reaches("before"));
    let _isolation = Isolation::allowed();
    acts.isolate(&plan).expect("isolate");
    assert!(!reaches("isolated"));
    assert!(connects(plan.server[0]), "the agent goes on");
    acts.release().expect("release");
    assert!(reaches("after"));
}

/// The adapter the server is reached through stays open to its frames: a host
/// whose server is a virtual machine beside it is not cut from it. The server
/// is here the machine behind the host itself.
#[test]
fn response_ac_006_a_server_that_is_a_virtual_machine_is_reached() {
    let name = std::env::var(GUEST).expect("the name of a WSL 2 distribution");
    let run = |command: &str| {
        std::process::Command::new("wsl.exe")
            .args(["-d", &name, "-e", "sh", "-c", command])
            .output()
            .expect("run a program of the machine's")
    };
    let shown = run("/sbin/ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1");
    let address: IpAddr = String::from_utf8_lossy(&shown.stdout)
        .trim()
        .parse()
        .expect("the machine's address");
    let listens = |port: &str| {
        std::process::Command::new("wsl.exe")
            .args(["-d", &name, "-e", "nc", "-lk", "-p", port, "-e", "true"])
            .spawn()
            .expect("listen in the machine")
    };
    let mut listening = [listens("8443"), listens("8444")];
    let (server, other) = (
        SocketAddr::new(address, 8443),
        SocketAddr::new(address, 8444),
    );
    for to in [server, other] {
        let since = std::time::Instant::now();
        while !connects(to) {
            assert!(since.elapsed() < Duration::from_secs(20), "before: {to}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    let _isolation = Isolation::allowed();
    let acts = InstalledActs::new();
    // An order would leave its WSL alone (response_ac_017).
    assert_eq!(acts.is_behind(server), Some(true));
    let plan = Plan {
        server: vec![server],
        resolvers: Vec::new(),
    };
    acts.isolate(&plan).expect("isolate");
    assert!(connects(server), "isolated");
    assert!(!connects(other), "and no other port of the same machine");
    acts.release().expect("release");
    for listening in &mut listening {
        let _ = listening.kill();
        let _ = listening.wait();
    }
}

/// Without a resolver in the plan, a server given by address, no DNS leaves.
#[test]
fn response_ac_006_a_server_by_address_leaves_no_dns() {
    let acts = InstalledActs::new();
    let own_resolver = acts
        .resolvers()
        .into_iter()
        .find(|address| address.is_ipv4() && !address.is_loopback())
        .map(|address| SocketAddr::new(address, 53))
        .expect("the host has a resolver");
    let mut other = OtherProgram::start();
    assert!(other.resolves_at(own_resolver));
    let _isolation = Isolation::allowed();
    let plan = Plan {
        server: vec![resolved(SERVER, 443)],
        resolvers: Vec::new(),
    };
    acts.isolate(&plan).expect("isolate");
    assert!(!other.resolves_at(own_resolver));
    assert!(connects(plan.server[0]));
    acts.release().expect("release");
    assert!(other.resolves_at(own_resolver));
}

#[test]
fn response_ac_006_a_transaction_that_fails_half_way_leaves_nothing() {
    let _isolation = Isolation::allowed();
    let program = wfp::application(&std::env::current_exe().expect("this executable"))
        .expect("name this executable");
    let mut set = filters::set(&whole_plan(), &program, &[], adapters::own_addresses());
    // The last one has the key of the first, which Windows refuses.
    set.push(set[0].clone());
    let refusal = wfp::apply(&set).expect_err("the transaction fails");
    note("the refusal", refusal);
    assert_eq!(refusal.step, "add a filter");
    assert_eq!(refusal.code, FWP_E_ALREADY_EXISTS as u32);
    assert_nothing_is_left("after a transaction that failed");
    assert!(connects(resolved(OTHER, 443)));

    // One that fails over an isolation leaves the isolation as it was.
    let acts = InstalledActs::new();
    acts.isolate(&whole_plan()).expect("isolate");
    let before = wfp::read().expect("read the filters");
    wfp::apply(&set).expect_err("the transaction fails");
    assert_eq!(wfp::read().expect("read the filters"), before);
    assert_eq!(acts.filters(), Filters::Whole);
}

/// Every filter of the set is there, the boot-time ones among them; one
/// missing is a partial set, which an isolation makes whole again.
#[test]
fn response_ac_006_a_partial_isolation_is_made_whole() {
    let _isolation = Isolation::allowed();
    let acts = InstalledActs::new();
    let plan = whole_plan();
    acts.isolate(&plan).expect("isolate");
    let set = filters::set(
        &plan,
        &[],
        &adapters::to(&plan.server),
        adapters::own_addresses(),
    );
    let keys = |mut keys: Vec<u128>| {
        keys.sort_unstable();
        keys
    };
    let wanted = keys(set.iter().map(|filter| filter.key).collect());
    let there = || {
        let found = wfp::read().expect("read the filters");
        assert!(found.iter().all(|filter| !filter.disabled));
        keys(found.into_iter().map(|filter| filter.key).collect())
    };
    assert_eq!(there(), wanted);

    for victim in [&set[0], set.last().expect("a filter")] {
        ByHand::open().delete(victim.key);
        assert_eq!(acts.filters(), Filters::Partial);
        acts.isolate(&plan).expect("isolate over what is left");
        assert_eq!(acts.filters(), Filters::Whole);
        assert_eq!(there(), wanted);
    }
    acts.release().expect("release");
    assert_nothing_is_left("after the release");
}

/// ADR-0023: on the host an administrator alone lifts an isolation. Windows'
/// default list would let Network Configuration Operators do it.
#[test]
fn response_ac_006_system_and_administrators_alone_can_change_it() {
    let _isolation = Isolation::allowed();
    let acts = InstalledActs::new();
    acts.isolate(&whole_plan()).expect("isolate");
    let hand = ByHand::open();
    let filters = wfp::read().expect("read the filters");
    assert!(!filters.is_empty());
    let mut lists = hand.access_lists(&filters.iter().map(|filter| filter.key).collect::<Vec<_>>());
    lists.sort();
    lists.dedup();
    note("the access lists of what an isolation adds", &lists);
    // Windows marks each list it keeps as one it works out the inheritance of
    // (`AI`); a protected one inherits nothing, and no entry says it did.
    let lists: Vec<String> = lists
        .iter()
        .map(|list| list.replacen("D:PAI(", "D:P(", 1))
        .collect();
    assert_eq!(lists, [wfp::OBJECT_SDDL]);
    // Windows' own tool sees it, which is what its silence means elsewhere. It
    // can take longer than the bound of the watchdog's test.
    assert!(netsh_names_the_product());
}

/// §Operational §5, *Following the server*: the server's permits alone change,
/// and one that stays is there again.
#[test]
fn response_ac_006_the_permits_follow_the_server() {
    let (old, new) = (resolved(SERVER, 443), resolved(OTHER, 443));
    let _isolation = Isolation::allowed();
    let acts = InstalledActs::new();
    acts.isolate(&Plan {
        server: vec![old],
        resolvers: Vec::new(),
    })
    .expect("isolate");
    assert!(connects(old));
    assert!(!connects(new));

    acts.replace_server(&[old, new]).expect("follow the server");
    assert_eq!(acts.filters(), Filters::Whole);
    assert!(connects(old));
    assert!(connects(new));

    acts.replace_server(&[new]).expect("follow the server");
    assert_eq!(acts.filters(), Filters::Whole);
    assert!(!connects(old));
    assert!(connects(new));
    let servers = wfp::read()
        .expect("read the filters")
        .iter()
        .filter(|filter| filter.mark.is_some_and(|mark| mark.part == Part::Server))
        .count();
    assert_eq!(
        servers, 4,
        "one address at both layers, and the adapter to it at the frames' two"
    );
}
