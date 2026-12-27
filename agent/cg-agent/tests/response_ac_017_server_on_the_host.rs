//! SPEC-037 response_ac_017 (a server on the host): where the server is this
//! host's own, or a machine's behind it, or Windows does not say, WSL is left
//! alone and the state is `partial`, unless WSL was off already. What is asked
//! about is the address that last answered over verified TLS, never what a
//! name resolves to. Which addresses are the host's own is asserted where
//! Windows is asked (`src/response/adapters.rs`).

mod response;

use std::net::SocketAddr;

use cg_agent::response::wsl::Record;
use cg_agent::response::{Acts as _, Channel, Filters, IsolationState, Outcome};
use response::{before_a_post, no_policy, obeyed, off, order, Host, ADDRESS, AGENT_ID, SERVER};

fn state(channel: &Channel) -> IsolationState {
    channel.body().0.isolation
}

#[test]
fn response_ac_017_wsl_is_left_alone_and_the_state_says_so() {
    for behind in [Some(true), None] {
        let host = Host::new();
        host.set_behind(behind);
        let (channel, _guard) = response::start(response::setup(None, &host));
        assert_eq!(obeyed(&channel, order(1, "isolate")).outcome, Outcome::Done);
        assert_eq!(host.filters(), Filters::Whole);
        before_a_post(&channel);
        assert_eq!(state(&channel), IsolationState::Partial, "{behind:?}");
        // On whole filters there is nothing left to do.
        let again = obeyed(&channel, order(2, "isolate"));
        assert_eq!(again.outcome, Outcome::Already, "{behind:?}");
        assert_eq!(host.wsl.changes(), [], "{behind:?}");
        assert_eq!(host.wsl.setting(), no_policy());
        assert_eq!(host.wsl.kept(), Record::None);
    }
}

#[test]
fn response_ac_017_wsl_that_was_off_already_is_no_part_missing() {
    let host = Host::new();
    host.set_behind(Some(true));
    host.wsl.set(off());
    let (channel, _guard) = response::start(response::setup(None, &host));
    obeyed(&channel, order(1, "isolate"));
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert_eq!(host.wsl.changes(), []);
}

/// Whoever controls the DNS adds an address of the host's own.
#[test]
fn response_ac_017_what_the_name_resolves_to_changes_nothing() {
    let host = Host::new();
    let server = SocketAddr::from(ADDRESS);
    let setup = response::setup(None, &host)
        .with_resolver(move |_, port| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port)), server]));
    let (channel, _guard) = response::start(setup);
    obeyed(&channel, order(1, "isolate"));
    assert_eq!(host.asked(), [server], "the address that answered, alone");
    assert_eq!(host.wsl.setting(), off());
    assert_eq!(state(&channel), IsolationState::Isolated);
}

/// Asked at each `isolate`, of the address that answered last, and not in
/// between.
#[test]
fn response_ac_017_the_address_is_asked_at_each_isolate() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    obeyed(&channel, order(1, "isolate"));
    let later = SocketAddr::from(([192, 0, 2, 20], 8443));
    channel.answered(later, channel.connections().mark());
    before_a_post(&channel);
    assert_eq!(host.asked(), [SocketAddr::from(ADDRESS)]);
    obeyed(&channel, order(2, "isolate"));
    assert_eq!(host.asked(), [SocketAddr::from(ADDRESS), later]);
}

/// With no address that answered there is none to ask about.
#[test]
fn response_ac_017_an_address_that_is_not_known_leaves_wsl_alone() {
    let host = Host::new();
    let (channel, _guard) = Channel::start(response::setup(None, &host), AGENT_ID, SERVER);
    obeyed(&channel, order(1, "isolate"));
    assert_eq!(host.asked(), []);
    assert_eq!(host.wsl.changes(), []);
    assert_eq!(state(&channel), IsolationState::Partial);
}
