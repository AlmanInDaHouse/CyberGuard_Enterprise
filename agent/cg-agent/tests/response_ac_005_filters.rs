//! SPEC-037 response_ac_005 (the set of filters): for a server by name, by
//! IPv4 and by IPv6 address, the set built is exactly §Operational §5's: no
//! DNS permit without a name, each permit at both layers, the boot-time set
//! without the server, and the machines behind the host's own address
//! translation cut at the layer of the frames, but for the adapter the agent
//! reaches its server through. And what a host's filters say of its isolation
//! (§Data contracts §2, `isolation`). Nothing here reaches Windows: the
//! filters themselves are the disposable runner's ([R]).

mod common;
mod response;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(windows)]
use cg_agent::response::adapters;
use cg_agent::response::filters::{
    self, reading, Action, Condition, Filter, Found, Life, Mark, OwnAddresses, BLOCK_WEIGHT,
    PERMIT_WEIGHT,
};
use cg_agent::response::{resolvers, Acts, Channel, Filters, Plan, Setup};
use response::{Call, Host, AGENT_ID};

/// The agent's executable as Windows names it in a filter: any bytes here.
const EXECUTABLE: &[u8] = b"the agent";
/// The adapter the host reaches the server through: any number here.
const UPLINK: u64 = 7;

fn address(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

/// The plan an isolation makes for the agent whose server is `url`.
fn plan(url: &str, resolved: Option<&[&str]>) -> Plan {
    let host = Host::new();
    let mut setup = Setup::service(response::pinned(None), Arc::clone(&host) as Arc<dyn Acts>);
    if let Some(resolved) = resolved {
        let resolved: Vec<SocketAddr> = resolved.iter().map(|text| address(text)).collect();
        setup = setup.with_resolver(move |_, _| Ok(resolved.clone()));
    }
    let (channel, _guard) = Channel::start(setup, AGENT_ID, url);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    assert!(host.wait_calls(1, Duration::from_secs(10)), "an isolation");
    match host.calls().remove(0) {
        Call::Isolate(plan) => plan,
        other => panic!("an isolation, not {other:?}"),
    }
}

/// A filter in words, all of it but its name, its key and its mark.
fn words(filter: &Filter) -> String {
    let mut words = vec![
        match filter.life {
            Life::Persistent => "persistent",
            Life::Boot => "boot",
        }
        .to_string(),
        format!("{:?}", filter.layer),
        match filter.action {
            Action::Block => "block",
            Action::Permit => "permit",
        }
        .to_string(),
    ];
    for condition in &filter.conditions {
        words.push(match condition {
            Condition::Loopback => "loopback".to_string(),
            Condition::Application(id) => {
                assert_eq!(id, EXECUTABLE);
                "agent".to_string()
            }
            Condition::Protocol(number) => format!("protocol {number}"),
            Condition::RemoteAddress(address) => format!("to {address}"),
            Condition::RemotePort(port) => format!("port {port}"),
            Condition::LocalPort(port) => format!("from port {port}"),
            Condition::IcmpType(number) => format!("type {number}"),
            Condition::VirtualMachine => "a virtual machine's".to_string(),
            Condition::VirtualAdapter => "at a virtual machine's adapter".to_string(),
            Condition::Adapter(luid) => format!("adapter {luid}"),
        });
    }
    words.join(", ")
}

/// §Operational §5's blocks and its permits of loopback, DHCP and ICMPv6, as
/// each of the two sets has them.
const ALWAYS: [&str; 22] = [
    "ConnectV4, block",
    "ConnectV6, block",
    "AcceptV4, block",
    "AcceptV6, block",
    "ForwardV4, block",
    "ForwardV6, block",
    "ConnectV4, permit, loopback",
    "ConnectV6, permit, loopback",
    "AcceptV4, permit, loopback",
    "AcceptV6, permit, loopback",
    "ConnectV4, permit, protocol 17, from port 68, port 67",
    "AcceptV4, permit, protocol 17, from port 68, port 67",
    "ConnectV6, permit, protocol 17, from port 546, port 547",
    "AcceptV6, permit, protocol 17, from port 546, port 547",
    "ConnectV6, permit, protocol 58, type 133",
    "AcceptV6, permit, protocol 58, type 133",
    "ConnectV6, permit, protocol 58, type 134",
    "AcceptV6, permit, protocol 58, type 134",
    "ConnectV6, permit, protocol 58, type 135",
    "AcceptV6, permit, protocol 58, type 135",
    "ConnectV6, permit, protocol 58, type 136",
    "AcceptV6, permit, protocol 58, type 136",
];

/// What the running set has beside them whatever its server is. Windows takes
/// no boot-time filter at the layers of the frames.
const RUNNING: [&str; 6] = [
    "FrameIn, block, a virtual machine's",
    "FrameOut, block, a virtual machine's",
    "FrameIn, block, at a virtual machine's adapter",
    "FrameOut, block, at a virtual machine's adapter",
    "FrameIn, permit, adapter 7",
    "FrameOut, permit, adapter 7",
];

/// The whole set, given what only the running one permits.
fn whole(server_and_resolvers: &[&str]) -> Vec<String> {
    let mut whole: Vec<String> = ALWAYS
        .iter()
        .flat_map(|filter| [format!("persistent, {filter}"), format!("boot, {filter}")])
        .chain(
            RUNNING
                .iter()
                .chain(server_and_resolvers)
                .map(|filter| format!("persistent, {filter}")),
        )
        .collect();
    whole.sort();
    whole
}

fn built(plan: &Plan) -> Vec<String> {
    let mut built: Vec<String> = filters::set(plan, EXECUTABLE, &[UPLINK], OwnAddresses::Outside)
        .iter()
        .map(words)
        .collect();
    built.sort();
    built
}

#[test]
fn response_ac_005_the_set_for_a_server_by_name() {
    let plan = plan(
        "https://cyberguard.test:8443",
        Some(&["192.0.2.10:8443", "[2001:db8::10]:8443"]),
    );
    assert_eq!(
        built(&plan),
        whole(&[
            "ConnectV4, permit, agent, protocol 6, to 192.0.2.10, port 8443",
            "AcceptV4, permit, agent, protocol 6, to 192.0.2.10, port 8443",
            "ConnectV6, permit, agent, protocol 6, to 2001:db8::10, port 8443",
            "AcceptV6, permit, agent, protocol 6, to 2001:db8::10, port 8443",
            // The test's host has one resolver.
            "ConnectV4, permit, protocol 17, to 192.0.2.53, port 53",
            "AcceptV4, permit, protocol 17, to 192.0.2.53, port 53",
            "ConnectV4, permit, protocol 6, to 192.0.2.53, port 53",
            "AcceptV4, permit, protocol 6, to 192.0.2.53, port 53",
        ])
    );
}

#[test]
fn response_ac_005_the_set_for_a_server_by_ipv4_address_has_no_dns() {
    let plan = plan("https://192.0.2.10:8443/", None);
    assert_eq!(
        built(&plan),
        whole(&[
            "ConnectV4, permit, agent, protocol 6, to 192.0.2.10, port 8443",
            "AcceptV4, permit, agent, protocol 6, to 192.0.2.10, port 8443",
        ])
    );
}

#[test]
fn response_ac_005_the_set_for_a_server_by_ipv6_address_has_no_dns() {
    for (url, port) in [
        ("https://[2001:db8::10]:8443", 8443),
        ("https://[2001:db8::10]", 443),
    ] {
        let plan = plan(url, None);
        assert_eq!(
            built(&plan),
            whole(&[
                &format!("ConnectV6, permit, agent, protocol 6, to 2001:db8::10, port {port}"),
                &format!("AcceptV6, permit, agent, protocol 6, to 2001:db8::10, port {port}"),
            ]),
            "{url}"
        );
    }
}

/// Resolvers of both families, and each address once, however it is given.
#[test]
fn response_ac_005_each_address_has_its_permits_once() {
    let plan = Plan {
        server: vec![
            address("192.0.2.10:443"),
            address("192.0.2.10:443"),
            // The same address as a socket of both families names it.
            address("[::ffff:192.0.2.10]:443"),
        ],
        resolvers: vec![
            "2001:db8::53".parse().unwrap(),
            "192.0.2.53".parse().unwrap(),
            "192.0.2.53".parse().unwrap(),
        ],
    };
    assert_eq!(
        built(&plan),
        whole(&[
            "ConnectV4, permit, agent, protocol 6, to 192.0.2.10, port 443",
            "AcceptV4, permit, agent, protocol 6, to 192.0.2.10, port 443",
            "ConnectV6, permit, protocol 17, to 2001:db8::53, port 53",
            "AcceptV6, permit, protocol 17, to 2001:db8::53, port 53",
            "ConnectV6, permit, protocol 6, to 2001:db8::53, port 53",
            "AcceptV6, permit, protocol 6, to 2001:db8::53, port 53",
            "ConnectV4, permit, protocol 17, to 192.0.2.53, port 53",
            "AcceptV4, permit, protocol 17, to 192.0.2.53, port 53",
            "ConnectV4, permit, protocol 6, to 192.0.2.53, port 53",
            "AcceptV4, permit, protocol 6, to 192.0.2.53, port 53",
        ])
    );
}

fn some_plan() -> Plan {
    Plan {
        server: vec![address("192.0.2.10:443"), address("[2001:db8::10]:443")],
        resolvers: vec!["192.0.2.53".parse().unwrap()],
    }
}

#[test]
fn response_ac_005_every_permit_weighs_more_than_every_block() {
    const { assert!(PERMIT_WEIGHT > BLOCK_WEIGHT) };
    let set = filters::set(&some_plan(), EXECUTABLE, &[UPLINK], OwnAddresses::Outside);
    for action in [Action::Permit, Action::Block] {
        assert!(set.iter().any(|filter| filter.action == action));
    }
    for filter in set {
        let expected = match filter.action {
            Action::Permit => PERMIT_WEIGHT,
            Action::Block => BLOCK_WEIGHT,
        };
        assert_eq!(filter.weight, expected, "{}", words(&filter));
    }
}

/// The keys are the product's: the same for the same filter on every host and
/// in every version, and each its own.
#[test]
fn response_ac_005_the_keys_are_fixed() {
    assert_eq!(filters::PROVIDER, 0x0fce98a8_e1c4_4bb0_825d_b6062b95d907);
    assert_eq!(filters::SUBLAYER, 0xf69bc73d_cf2d_4c63_ad21_20260cecee20);
    assert_eq!(filters::PROVIDER_SERVICE, "CyberGuardAgent");

    let set = filters::set(&some_plan(), EXECUTABLE, &[UPLINK], OwnAddresses::Outside);
    let keys: HashSet<u128> = set.iter().map(|filter| filter.key).collect();
    assert_eq!(keys.len(), set.len(), "one key each");
    assert!(!keys.contains(&0), "Windows would choose a zero one");
    // The executable's path is not in them: it is no part of what a filter is.
    let elsewhere: HashSet<u128> = filters::set(
        &some_plan(),
        b"another path",
        &[UPLINK],
        OwnAddresses::Outside,
    )
    .iter()
    .map(|filter| filter.key)
    .collect();
    assert_eq!(keys, elsewhere);
    // A known answer for each set.
    let key = |wanted: &str| {
        set.iter()
            .find(|filter| words(filter) == wanted)
            .map(|filter| format!("{:032x}", filter.key))
            .unwrap_or_else(|| panic!("{wanted}"))
    };
    assert_eq!(
        [
            key("persistent, ConnectV4, block"),
            key("boot, ConnectV4, block"),
            key("persistent, ConnectV4, permit, agent, protocol 6, to 192.0.2.10, port 443"),
        ],
        [
            "5445b9ae09b4808197d964eb216d433f".to_string(),
            "e97d835c07d584cc8fe70cf51d074332".to_string(),
            "282decdac4e086d4af89c99f19ab5da4".to_string(),
        ]
    );
}

/// The server's permits are the ones that follow its addresses, alone.
#[test]
fn response_ac_005_the_servers_permits_are_a_part_of_the_set() {
    let set = filters::set(&some_plan(), EXECUTABLE, &[UPLINK], OwnAddresses::Outside);
    let server = filters::server(&some_plan().server, EXECUTABLE, &[UPLINK]);
    assert_eq!(server.len(), 6);
    for filter in &server {
        assert!(set.contains(filter), "{}", words(filter));
        assert!(
            filter
                .conditions
                .contains(&Condition::Application(EXECUTABLE.to_vec()))
                || filter.conditions == [Condition::Adapter(UPLINK)],
            "{}",
            words(filter)
        );
    }
    let others = set.iter().filter(|filter| !server.contains(filter));
    for filter in others {
        assert_ne!(filter.mark.part, server[0].mark.part, "{}", words(filter));
    }
}

/// A host that is a Hyper-V machine itself keeps its own cards, whose addresses
/// are of the range: only the frames of a machine of it are blocked.
#[test]
fn response_ac_005_a_host_that_is_a_machine_keeps_its_own_cards() {
    let set = filters::set(&some_plan(), EXECUTABLE, &[UPLINK], OwnAddresses::InRange);
    assert_eq!(reading(&found(&set)), Filters::Whole);
    let whole = filters::set(&some_plan(), EXECUTABLE, &[UPLINK], OwnAddresses::Outside);
    let mut missing: Vec<String> = whole
        .iter()
        .filter(|filter| !set.iter().any(|other| other.key == filter.key))
        .map(words)
        .collect();
    missing.sort();
    assert_eq!(
        missing,
        [
            "persistent, FrameIn, block, at a virtual machine's adapter",
            "persistent, FrameOut, block, at a virtual machine's adapter",
        ]
    );
    assert_eq!(set.len(), whole.len() - 2);
}

/// A host whose way to the server cannot be read is isolated all the same.
#[test]
fn response_ac_005_no_adapter_is_no_permit_of_one() {
    let set = filters::set(&some_plan(), EXECUTABLE, &[], OwnAddresses::Outside);
    assert_eq!(reading(&found(&set)), Filters::Whole);
    assert!(set
        .iter()
        .all(|filter| !matches!(filter.conditions[..], [Condition::Adapter(_)])));
    assert_eq!(
        set.iter()
            .filter(|filter| {
                filter.conditions == [Condition::VirtualMachine]
                    || filter.conditions == [Condition::VirtualAdapter]
            })
            .count(),
        4
    );
}

// The host's resolvers, which a server by name needs.

/// The addresses Windows gives an adapter with no IPv6 resolver are no
/// resolver's.
#[test]
fn response_ac_005_a_placeholder_is_no_resolver() {
    let answers = |text: &str| resolvers::answers(&text.parse().expect("an address"));
    for text in [
        "fec0:0:0:ffff::1",
        "fec0:0:0:ffff::2",
        "fec0:0:0:ffff::3",
        "0.0.0.0",
        "::",
    ] {
        assert!(!answers(text), "{text}");
    }
    for text in [
        "192.0.2.53",
        "127.0.0.1",
        "2001:db8::53",
        "fe80::1",
        "fec0:0:0:ffff::4",
        "fec0:0:0:fffe::1",
        "fec0:0:0:ffff:1::1",
    ] {
        assert!(answers(text), "{text}");
    }
}

/// Read from Windows, as `Get-DnsClientServerAddress` gives them for the
/// adapters that are up.
#[cfg(windows)]
#[test]
fn response_ac_005_the_resolvers_are_this_hosts() {
    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$up = Get-NetAdapter -IncludeHidden | Where-Object Status -eq 'Up' | \
             ForEach-Object ifIndex; \
             Get-DnsClientServerAddress | Where-Object { $up -contains $_.InterfaceIndex } | \
             ForEach-Object ServerAddresses",
        ])
        .output()
        .expect("run PowerShell");
    assert!(output.status.success(), "{output:?}");
    let expected: HashSet<std::net::IpAddr> = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        // Without an IPv6 address's zone, which no filter has.
        .map(|text| text.split('%').next().unwrap_or(text))
        .map(|text| text.parse().expect("an address"))
        .filter(resolvers::answers)
        .collect();
    let read = resolvers::of_this_host().expect("the host's resolvers");
    let read_once: HashSet<std::net::IpAddr> = read.iter().copied().collect();
    assert_eq!(read.len(), read_once.len(), "each once: {read:?}");
    assert_eq!(read_once, expected);
}

/// The index of the adapter `luid` is, as Windows' own tools name it.
#[cfg(windows)]
fn index_of(luid: u64) -> u32 {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH,
    };
    let mut index = 0;
    // SAFETY: a LUID and an out-value that live for the call.
    let code = unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut index) };
    assert_eq!(code, 0, "the index of an adapter");
    index
}

/// The adapter of each address, as `Find-NetRoute` gives it, which sends
/// nothing: loopback's for this host's own.
#[cfg(windows)]
#[test]
fn response_ac_005_the_adapters_are_those_the_host_reaches_the_server_through() {
    let addresses = ["127.0.0.1", "::1", "192.0.2.10"];
    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "foreach ($to in '{}') {{ try {{ (Find-NetRoute -RemoteIPAddress $to \
                 -ErrorAction Stop)[0].InterfaceIndex }} catch {{ 'none' }} }}",
                addresses.join("','")
            ),
        ])
        .output()
        .expect("run PowerShell");
    assert!(output.status.success(), "{output:?}");
    let expected: Vec<Option<u32>> = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .map(|index| index.parse().ok())
        .collect();
    let read: Vec<Option<u32>> = addresses
        .iter()
        .map(|to| {
            let to = SocketAddr::new(to.parse().expect("an address"), 443);
            adapters::to(&[to, to]).first().map(|luid| index_of(*luid))
        })
        .collect();
    assert_eq!(read, expected);
    let both = adapters::to(&[address("127.0.0.1:443"), address("127.0.0.2:443")]);
    assert_eq!(both.len(), 1, "each once: {both:?}");
}

/// Windows names a program in a filter by its device path, in lower case;
/// read here without opening the filtering engine.
#[cfg(windows)]
#[test]
fn response_ac_005_the_executable_is_named_as_windows_names_it() {
    let path = std::env::current_exe().expect("this executable");
    let name = cg_agent::response::wfp::application(&path).expect("its name");
    let units: Vec<u16> = name
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .collect();
    let name = String::from_utf16(&units).expect("text");
    let name = name.strip_suffix('\0').expect("a NUL at its end");
    let translated = cg_agent::paths::DevicePathMap::from_system().translate(name);
    assert_eq!(
        translated.to_lowercase(),
        path.display().to_string().to_lowercase()
    );
}

/// Read from the filtering platform, which adds nothing: this host was never
/// isolated by the installed agent.
#[cfg(windows)]
#[test]
fn response_ac_005_a_host_never_isolated_has_none() {
    let acts = cg_agent::response::acts::InstalledActs::new();
    assert_eq!(acts.filters(), Filters::None);
}

// What the host's filters say.

fn found(set: &[Filter]) -> Vec<Found> {
    set.iter()
        .map(|filter| Found {
            key: filter.key,
            mark: Some(filter.mark),
            disabled: false,
        })
        .collect()
}

#[test]
fn response_ac_005_a_whole_set_is_read_as_whole_and_any_other_as_partial() {
    assert_eq!(reading(&[]), Filters::None);
    for plan in [
        some_plan(),
        Plan {
            server: vec![address("192.0.2.10:443")],
            resolvers: Vec::new(),
        },
    ] {
        let all = found(&filters::set(
            &plan,
            EXECUTABLE,
            &[UPLINK],
            OwnAddresses::Outside,
        ));
        assert_eq!(reading(&all), Filters::Whole);
        // Whichever is missing, or is there and not enforced, the set is not
        // whole.
        for index in 0..all.len() {
            let mut without = all.clone();
            without.remove(index);
            assert_eq!(reading(&without), Filters::Partial, "without {index}");
            let mut disabled = all.clone();
            disabled[index].disabled = true;
            assert_eq!(reading(&disabled), Filters::Partial, "disabled {index}");
        }
        assert_eq!(reading(&all[..1]), Filters::Partial);
    }
}

/// Windows leaves the filters of a service that does not start automatically
/// where they are, and enforces none: they are there, and the host is not
/// isolated.
#[test]
fn response_ac_005_filters_that_are_all_disabled_are_no_isolation() {
    let mut all = found(&filters::set(
        &some_plan(),
        EXECUTABLE,
        &[UPLINK],
        OwnAddresses::Outside,
    ));
    for filter in &mut all {
        filter.disabled = true;
    }
    assert_eq!(reading(&all), Filters::Partial);
}

/// After the server moved, the set is whole with its new permits, however
/// many they are.
#[test]
fn response_ac_005_a_set_whose_server_moved_is_whole() {
    let set = filters::set(&some_plan(), EXECUTABLE, &[UPLINK], OwnAddresses::Outside);
    let old = filters::server(&some_plan().server, EXECUTABLE, &[UPLINK]);
    let new = filters::server(&[address("192.0.2.77:443")], EXECUTABLE, &[8, 9, 9]);
    assert_eq!(new.len(), 6, "each adapter once");
    let mut now: Vec<Filter> = set.into_iter().filter(|f| !old.contains(f)).collect();
    now.extend(new);
    assert_eq!(reading(&found(&now)), Filters::Whole);
}

/// A filter of the provider's that carries no mark, or one of a form this
/// agent does not know, makes no whole set.
#[test]
fn response_ac_005_a_mark_is_read_back_as_written() {
    for filter in filters::set(&some_plan(), EXECUTABLE, &[UPLINK], OwnAddresses::Outside) {
        assert_eq!(Mark::parse(&filter.mark.bytes()), Some(filter.mark));
    }
    for bytes in [
        &[][..],
        &[1],
        &[9, 1, 1, 0],
        &[1, 9, 1, 0],
        &[1, 1, 1, 0, 0],
    ] {
        assert_eq!(Mark::parse(bytes), None, "{bytes:?}");
    }
    let mut all = found(&filters::set(
        &some_plan(),
        EXECUTABLE,
        &[UPLINK],
        OwnAddresses::Outside,
    ));
    all[0].mark = None;
    assert_eq!(reading(&all), Filters::Partial);
}
