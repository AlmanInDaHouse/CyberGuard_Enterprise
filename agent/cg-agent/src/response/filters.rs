//! The filters of an isolation (SPEC-037 §Operational §5) as values: the
//! exact set for a server, its addresses and port, the host's resolvers and
//! the agent's executable, and what the filters a host has say of its
//! isolation. Pure: `super::wfp` gives them to Windows.
//!
//! The set narrows and opens nothing: its permits are ordinary ones, which
//! another product's block still overrides, and its blocks are of everything
//! at the layers where Windows authorises a connection, whichever side opened
//! it, and where it forwards another's traffic. It is there twice, but for
//! the permits only a running agent uses: once persistent, enforced while the
//! filtering engine runs, and once at boot, from the start of the TCP/IP
//! driver until then; Windows allows no filter to be both.
//!
//! Each filter says, in the data Windows keeps with it for its provider, how
//! many its part of the set has, so that a host's filters show whether any is
//! missing without the agent's memory of what it added.

use std::net::{IpAddr, SocketAddr};

use sha2::{Digest, Sha256};

use super::{Filters, Plan};

/// The provider's fixed key, as the 128 bits its text form reads.
pub const PROVIDER: u128 = 0x0fce98a8_e1c4_4bb0_825d_b6062b95d907;
/// The sublayer's.
pub const SUBLAYER: u128 = 0xf69bc73d_cf2d_4c63_ad21_20260cecee20;
/// The service whose automatic start keeps the provider's filters in force at
/// each boot: the agent's (SPEC-024 §Data contracts §3).
pub const PROVIDER_SERVICE: &str = "CyberGuardAgent";
/// The sublayer's weight, the highest: its blocks are decided first.
pub const SUBLAYER_WEIGHT: u16 = u16::MAX;
/// The weights inside the sublayer, each one of the 16 ranges Windows orders
/// filters in: every permit above every block.
pub const PERMIT_WEIGHT: u8 = 15;
pub const BLOCK_WEIGHT: u8 = 0;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const DNS_PORT: u16 = 53;

/// Where a filter is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    /// A connection, or a datagram's first, that this host opens
    /// (`FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `_V6`).
    ConnectV4,
    ConnectV6,
    /// One that another opens to it (`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` and
    /// `_V6`).
    AcceptV4,
    AcceptV6,
    /// A packet it forwards for another (`FWPM_LAYER_IPFORWARD_V4` and
    /// `_V6`).
    ForwardV4,
    ForwardV6,
    /// An Ethernet frame that arrives at one of its adapters, or leaves it
    /// (`FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET` and `_OUTBOUND_`): the one
    /// place that sees what a machine behind the host's own address
    /// translation sends through it.
    FrameIn,
    FrameOut,
}

impl Layer {
    pub const ALL: [Layer; 8] = [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::AcceptV4,
        Layer::AcceptV6,
        Layer::ForwardV4,
        Layer::ForwardV6,
        Layer::FrameIn,
        Layer::FrameOut,
    ];
    /// Those an isolation blocks whole, at boot too.
    const CLOSED: [Layer; 6] = [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::AcceptV4,
        Layer::AcceptV6,
        Layer::ForwardV4,
        Layer::ForwardV6,
    ];
    /// Those of the frames, where Windows takes no boot-time filter.
    const FRAMES: [Layer; 2] = [Layer::FrameIn, Layer::FrameOut];
    /// The two of each family where a connection is authorised. Windows
    /// checks an open one again at the layer where it was opened, whichever
    /// way the packet goes, so each permit is at both.
    const V4: [Layer; 2] = [Layer::ConnectV4, Layer::AcceptV4];
    const V6: [Layer; 2] = [Layer::ConnectV6, Layer::AcceptV6];

    fn of(address: IpAddr) -> [Layer; 2] {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// When a filter is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Life {
    /// While the filtering engine runs, across its restarts.
    Persistent,
    /// From the start of the TCP/IP driver until the engine runs.
    Boot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Block,
    Permit,
}

/// What a filter asks of the traffic; all of a filter's hold at once.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Condition {
    Loopback,
    /// The program, as `FwpmGetAppIdFromFileName0` names it.
    Application(Vec<u8>),
    Protocol(u8),
    RemoteAddress(IpAddr),
    RemotePort(u16),
    LocalPort(u16),
    IcmpType(u16),
    /// The other end's hardware address is of the range Microsoft gives
    /// virtual machines, [`VIRTUAL_MACHINES`].
    VirtualMachine,
    /// This end's is: the frame meets the host at an adapter Windows made for
    /// its virtual machines, whatever address the machine itself was given.
    VirtualAdapter,
    /// The host's adapter, by its LUID, which stays across restarts.
    Adapter(u64),
}

/// The first and the last hardware address of the range Hyper-V takes those of
/// its machines from, a WSL 2 distribution's, a container's with a kernel of
/// its own, a sandbox's, and those of the adapters it gives the host toward
/// them.
pub const VIRTUAL_MACHINES: ([u8; 6], [u8; 6]) = (
    [0x00, 0x15, 0x5d, 0x00, 0x00, 0x00],
    [0x00, 0x15, 0x5d, 0xff, 0xff, 0xff],
);

/// The part of the set a filter belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// All that stays from an isolation to its release.
    Frame,
    /// The server's permits, and those of the adapters the host reaches it
    /// through, which follow its addresses.
    Server,
}

/// What a filter carries for its provider: its part, and how many filters
/// that part has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mark {
    pub part: Part,
    pub of: u16,
}

/// One filter, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub key: u128,
    /// What `netsh wfp show filters` shows of it.
    pub name: &'static str,
    pub layer: Layer,
    pub life: Life,
    pub action: Action,
    pub weight: u8,
    pub conditions: Vec<Condition>,
    pub mark: Mark,
}

/// A filter of the product's that a host has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub key: u128,
    pub mark: Option<Mark>,
    /// It is there and Windows does not enforce it: at the engine's start the
    /// provider's service did not start automatically.
    pub disabled: bool,
}

/// The first byte of a mark: its form.
const MARK_FORM: u8 = 1;

impl Mark {
    pub fn bytes(self) -> [u8; 4] {
        let part = match self.part {
            Part::Frame => 1,
            Part::Server => 2,
        };
        let [low, high] = self.of.to_le_bytes();
        [MARK_FORM, part, low, high]
    }

    /// The mark `bytes` are; `None` for any other form.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let [MARK_FORM, part, low, high] = *bytes else {
            return None;
        };
        let part = match part {
            1 => Part::Frame,
            2 => Part::Server,
            _ => return None,
        };
        let of = u16::from_le_bytes([low, high]);
        Some(Mark { part, of })
    }
}

/// Where the hardware addresses are of the adapters the host uses for itself: its
/// network cards, and any other with a way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnAddresses {
    /// Outside [`VIRTUAL_MACHINES`], as a computer's are.
    Outside,
    /// In it, one at least: the host is a Hyper-V machine itself, or has its own
    /// network on a virtual switch; or they could not be read.
    InRange,
}

/// The exact set of `plan`, for the agent that Windows names `executable` and
/// that reaches its server through the `adapters`.
///
/// Where an adapter the host uses for itself has an address of the same range
/// as those toward its machines, the frames are not blocked by this end's
/// address: a second one, with the resolvers or the way to the server once the
/// first is gone, would be cut with them.
pub fn set(plan: &Plan, executable: &[u8], adapters: &[u64], own: OwnAddresses) -> Vec<Filter> {
    let mut frame = always(Life::Persistent);
    let ends = match own {
        OwnAddresses::Outside => vec![Condition::VirtualMachine, Condition::VirtualAdapter],
        OwnAddresses::InRange => vec![Condition::VirtualMachine],
    };
    for end in ends {
        for layer in Layer::FRAMES {
            frame.push(filter(
                "CyberGuard isolation: block the virtual machines behind this host",
                layer,
                Life::Persistent,
                Action::Block,
                vec![end.clone()],
            ));
        }
    }
    for resolver in distinct(plan.resolvers.iter().copied()) {
        for protocol in [UDP, TCP] {
            for layer in Layer::of(resolver) {
                frame.push(permit(
                    "CyberGuard isolation: permit the host's DNS resolvers",
                    layer,
                    Life::Persistent,
                    vec![
                        Condition::Protocol(protocol),
                        Condition::RemoteAddress(resolver),
                        Condition::RemotePort(DNS_PORT),
                    ],
                ));
            }
        }
    }
    frame.extend(always(Life::Boot));
    let mut set = marked(Part::Frame, frame);
    set.extend(server(&plan.server, executable, adapters));
    set
}

/// The server's permits alone: what is put in place of others when its
/// addresses change (§Operational §5, *Following the server*).
///
/// The adapters are there for a host that is a virtual machine itself, whose
/// server or gateway may be another one of the range that is blocked. Their
/// permit is of the frames alone: what a program sends through them still
/// meets the blocks above.
pub fn server(server: &[SocketAddr], executable: &[u8], adapters: &[u64]) -> Vec<Filter> {
    let addresses = distinct(server.iter().map(|to| (to.ip().to_canonical(), to.port())));
    let permits = addresses.into_iter().flat_map(|(address, port)| {
        Layer::of(address).map(|layer| {
            permit(
                "CyberGuard isolation: permit the agent to its server",
                layer,
                Life::Persistent,
                vec![
                    Condition::Application(executable.to_vec()),
                    Condition::Protocol(TCP),
                    Condition::RemoteAddress(address),
                    Condition::RemotePort(port),
                ],
            )
        })
    });
    let mut permits: Vec<Filter> = permits.collect();
    for adapter in distinct(adapters.iter().copied()) {
        for layer in Layer::FRAMES {
            permits.push(permit(
                "CyberGuard isolation: permit the adapter to the server",
                layer,
                Life::Persistent,
                vec![Condition::Adapter(adapter)],
            ));
        }
    }
    marked(Part::Server, permits)
}

/// What an isolation has whatever its server is, at boot too: the blocks, and
/// the permits of loopback, DHCP and ICMPv6's neighbour discovery.
fn always(life: Life) -> Vec<Filter> {
    let mut filters: Vec<Filter> = Layer::CLOSED
        .into_iter()
        .map(|layer| {
            filter(
                "CyberGuard isolation: block everything",
                layer,
                life,
                Action::Block,
                Vec::new(),
            )
        })
        .collect();
    for layer in Layer::V4.into_iter().chain(Layer::V6) {
        filters.push(permit(
            "CyberGuard isolation: permit loopback",
            layer,
            life,
            vec![Condition::Loopback],
        ));
    }
    // The client's port and the server's, in each family.
    for (layers, client, server) in [(Layer::V4, 68, 67), (Layer::V6, 546, 547)] {
        for layer in layers {
            filters.push(permit(
                "CyberGuard isolation: permit DHCP",
                layer,
                life,
                vec![
                    Condition::Protocol(UDP),
                    Condition::LocalPort(client),
                    Condition::RemotePort(server),
                ],
            ));
        }
    }
    // Router and neighbour solicitations and advertisements.
    for number in 133..=136 {
        for layer in Layer::V6 {
            filters.push(permit(
                "CyberGuard isolation: permit ICMPv6 neighbour discovery",
                layer,
                life,
                vec![Condition::Protocol(ICMPV6), Condition::IcmpType(number)],
            ));
        }
    }
    filters
}

fn permit(name: &'static str, layer: Layer, life: Life, conditions: Vec<Condition>) -> Filter {
    filter(name, layer, life, Action::Permit, conditions)
}

/// A filter whose mark is still to be set.
fn filter(
    name: &'static str,
    layer: Layer,
    life: Life,
    action: Action,
    conditions: Vec<Condition>,
) -> Filter {
    Filter {
        key: key(layer, life, action, &conditions),
        name,
        layer,
        life,
        action,
        weight: match action {
            Action::Block => BLOCK_WEIGHT,
            Action::Permit => PERMIT_WEIGHT,
        },
        conditions,
        mark: Mark {
            part: Part::Frame,
            of: 0,
        },
    }
}

/// `filters` as the whole of `part`.
fn marked(part: Part, mut filters: Vec<Filter>) -> Vec<Filter> {
    let of = u16::try_from(filters.len()).unwrap_or(u16::MAX);
    for filter in &mut filters {
        filter.mark = Mark { part, of };
    }
    filters
}

/// A filter's fixed key: the first 128 bits of the SHA-256 of what it is, in
/// words, as a UUID of version 8. The executable is not in it, since its path
/// is the host's.
fn key(layer: Layer, life: Life, action: Action, conditions: &[Condition]) -> u128 {
    let layer = match layer {
        Layer::ConnectV4 => "connect-v4",
        Layer::ConnectV6 => "connect-v6",
        Layer::AcceptV4 => "accept-v4",
        Layer::AcceptV6 => "accept-v6",
        Layer::ForwardV4 => "forward-v4",
        Layer::ForwardV6 => "forward-v6",
        Layer::FrameIn => "frame-in",
        Layer::FrameOut => "frame-out",
    };
    let life = match life {
        Life::Persistent => "persistent",
        Life::Boot => "boot",
    };
    let action = match action {
        Action::Block => "block",
        Action::Permit => "permit",
    };
    let mut words = format!("cyberguard-isolation|{layer}|{life}|{action}");
    for condition in conditions {
        words.push('|');
        words.push_str(&match condition {
            Condition::Loopback => "loopback".to_string(),
            Condition::Application(_) => "agent".to_string(),
            Condition::Protocol(number) => format!("protocol={number}"),
            Condition::RemoteAddress(address) => format!("remote-address={address}"),
            Condition::RemotePort(port) => format!("remote-port={port}"),
            Condition::LocalPort(port) => format!("local-port={port}"),
            Condition::IcmpType(number) => format!("icmp-type={number}"),
            Condition::VirtualMachine => "virtual-machine".to_string(),
            Condition::VirtualAdapter => "virtual-adapter".to_string(),
            Condition::Adapter(luid) => format!("adapter={luid}"),
        });
    }
    let digest = Sha256::digest(words.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    u128::from_be_bytes(bytes)
}

/// Each of `items` once, in order: Windows refuses a key it already has, and
/// a refusal would undo the whole isolation.
fn distinct<T: PartialEq>(items: impl Iterator<Item = T>) -> Vec<T> {
    let mut once = Vec::new();
    for item in items {
        if !once.contains(&item) {
            once.push(item);
        }
    }
    once
}

/// What the filters a host has say of its isolation (§Data contracts §2,
/// `isolation`): whole when each part has every filter its marks count, all
/// of them enforced.
pub fn reading(found: &[Found]) -> Filters {
    if found.is_empty() {
        return Filters::None;
    }
    let complete = |part: Part| {
        let marks: Vec<Mark> = found
            .iter()
            .filter(|filter| !filter.disabled)
            .filter_map(|filter| filter.mark)
            .filter(|mark| mark.part == part)
            .collect();
        !marks.is_empty() && marks.iter().all(|mark| usize::from(mark.of) == marks.len())
    };
    let known = found
        .iter()
        .all(|filter| filter.mark.is_some() && !filter.disabled);
    if known && complete(Part::Frame) && complete(Part::Server) {
        Filters::Whole
    } else {
        Filters::Partial
    }
}
