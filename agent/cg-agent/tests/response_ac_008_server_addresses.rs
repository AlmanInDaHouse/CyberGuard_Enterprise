//! SPEC-037 response_ac_008 (the server's addresses), with a resolver of the
//! test's: while isolated, new addresses replace the permits and keep the
//! last one that answered over verified TLS; a failure to resolve connects to
//! the recorded ones; a resolver that lies does not cut the agent from a
//! server that has not moved (§Operational §5, *Following the server*). Not
//! isolated, the agent connects as it did.

mod common;
mod response;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cg_agent::etw::EventRing;
use cg_agent::response::{Acts, Channel, Detail, Filters, Guard, IsolationState, Outcome, Setup};
use cg_agent::{Capture, SecureOptions};
use response::{Call, Host, AGENT_ID};

const TIMEOUT: Duration = Duration::from_secs(5);
const LONG: Duration = Duration::from_secs(20);

/// What the test's resolver answers: `None` is a failure.
#[derive(Clone, Default)]
struct Names {
    answer: Arc<Mutex<Option<Vec<SocketAddr>>>>,
    asked: Arc<AtomicUsize>,
}

impl Names {
    fn say(&self, answer: Option<&[SocketAddr]>) {
        *self.answer.lock().unwrap() = answer.map(<[SocketAddr]>::to_vec);
    }

    fn on(&self, setup: Setup) -> Setup {
        let names = self.clone();
        setup.with_resolver(move |_, _| {
            names.asked.fetch_add(1, Ordering::SeqCst);
            names
                .answer
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| std::io::Error::other("no answer from the resolver"))
        })
    }
}

fn address(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 8443))
}

/// A channel isolated from a server at 192.0.2.10, which it reached there.
async fn isolated(names: &Names, host: &Arc<Host>) -> (Arc<Channel>, Guard) {
    names.say(Some(&[address(10)]));
    let (channel, guard) = response::start(names.on(response::setup(None, host)));
    channel.answered(address(10), channel.connections().mark());
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    let isolated = common::wait_until(LONG, || {
        channel.body().0.isolation == IsolationState::Isolated
    });
    assert!(isolated.await);
    (channel, guard)
}

fn plans(host: &Host) -> Vec<Vec<SocketAddr>> {
    host.calls()
        .into_iter()
        .filter_map(|call| match call {
            Call::ReplaceServer(server) => Some(server),
            _ => None,
        })
        .collect()
}

fn sorted(mut addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addresses.sort();
    addresses
}

#[tokio::test]
async fn response_ac_008_new_addresses_replace_the_permits_and_keep_the_last_confirmed() {
    let names = Names::default();
    let host = Host::new();
    let (channel, _guard) = isolated(&names, &host).await;
    let Some(Call::Isolate(plan)) = host.calls().first().cloned() else {
        panic!("an isolation: {:#?}", host.calls());
    };
    assert_eq!(plan.server, [address(10)]);
    assert_eq!(plan.resolvers.len(), 1, "the server is given by name");

    // The same addresses change nothing.
    assert_eq!(channel.route(TIMEOUT).await, Some(vec![address(10)]));
    assert_eq!(plans(&host), Vec::<Vec<SocketAddr>>::new());

    // Others replace them, with the one that answered last.
    names.say(Some(&[address(20), address(21)]));
    let route = channel.route(TIMEOUT).await.expect("addresses");
    assert_eq!(route[0], address(10), "the confirmed one is tried first");
    assert_eq!(
        sorted(route),
        [address(10), address(20), address(21)],
        "then the new ones"
    );
    assert_eq!(
        plans(&host).into_iter().map(sorted).collect::<Vec<_>>(),
        [[address(10), address(20), address(21)]]
    );

    // Once a new one answers, the old one goes.
    channel.answered(address(20), channel.connections().mark());
    names.say(Some(&[address(20)]));
    assert_eq!(channel.route(TIMEOUT).await, Some(vec![address(20)]));
    assert_eq!(plans(&host).last(), Some(&vec![address(20)]));
}

#[tokio::test]
async fn response_ac_008_a_name_that_does_not_resolve_keeps_the_recorded_addresses() {
    let names = Names::default();
    let host = Host::new();
    let (channel, _guard) = isolated(&names, &host).await;
    names.say(None);
    assert_eq!(channel.route(TIMEOUT).await, Some(vec![address(10)]));
    names.say(Some(&[]));
    assert_eq!(channel.route(TIMEOUT).await, Some(vec![address(10)]));
    assert_eq!(plans(&host), Vec::<Vec<SocketAddr>>::new());
}

/// Nor does it keep the host from being isolated: the address of the agent's
/// last connection is one of the server's (§Operational §5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_008_the_last_connections_address_is_permitted() {
    for resolved in [None, Some([address(20)])] {
        let names = Names::default();
        names.say(resolved.as_ref().map(|addresses| addresses.as_slice()));
        let host = Host::new();
        let (channel, _guard) = response::start(names.on(response::setup(None, &host)));
        channel.answered(address(10), channel.connections().mark());
        channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
        let done = common::wait_until(LONG, || !response::results(&channel).is_empty()).await;
        assert!(done);
        let Some(Call::Isolate(plan)) = host.calls().first().cloned() else {
            panic!("an isolation: {:#?}", host.calls());
        };
        let mut expected = vec![address(10)];
        expected.extend(resolved.into_iter().flatten());
        assert_eq!(sorted(plan.server), expected);
    }
}

/// Permits that Windows refuses to replace leave the recorded ones, which are
/// the ones it lets through.
#[tokio::test]
async fn response_ac_008_permits_that_cannot_be_replaced_keep_the_recorded_addresses() {
    let names = Names::default();
    let host = Host::new();
    let (channel, _guard) = isolated(&names, &host).await;
    host.fail_with(Some(Detail::FilteringPlatform));
    names.say(Some(&[address(20)]));
    assert_eq!(channel.route(TIMEOUT).await, Some(vec![address(10)]));
    host.fail_with(None);
    let route = channel.route(TIMEOUT).await.expect("addresses");
    assert_eq!(sorted(route), [address(10), address(20)], "tried again");
}

/// A resolver that hangs does not take the request's time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_008_a_resolver_that_hangs_is_not_waited_for() {
    let host = Host::new();
    let slow = Arc::new(Mutex::new(false));
    let setup = {
        let slow = Arc::clone(&slow);
        response::setup(None, &host).with_resolver(move |_, _| {
            if *slow.lock().unwrap() {
                std::thread::sleep(Duration::from_secs(6));
            }
            Ok(vec![address(10)])
        })
    };
    let (channel, _guard) = response::start(setup);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    assert!(
        common::wait_until(LONG, || {
            channel.body().0.isolation == IsolationState::Isolated
        })
        .await
    );
    *slow.lock().unwrap() = true;
    let started = std::time::Instant::now();
    assert_eq!(channel.route(TIMEOUT).await, Some(vec![address(10)]));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

/// An address that lies is passed over, whatever it says before it proves to
/// be the server; it is the answer only when no address is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_ac_008_an_address_that_lies_is_passed_over() {
    use cg_agent::tls::{build_client_config, SecureSender, SendResult};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let pki = common::generate_test_pki(AGENT_ID);
    // Another server, under a certificate the anchor does not hold; one that
    // refuses the agent's certificate before it shows its own; and one that
    // accepts and says nothing.
    for kind in ["untrusted", "alert", "silent"] {
        let home = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
        let port: u16 = home.base_url.rsplit(':').next().unwrap().parse().unwrap();
        let there = (Ipv4Addr::new(127, 0, 0, 4), port);
        let raw = |alert: bool| async move {
            let listener = tokio::net::TcpListener::bind(there).await.expect("bind");
            tokio::spawn(async move {
                while let Ok((mut tcp, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut hello = [0u8; 4096];
                        let _ = tcp.read(&mut hello).await;
                        if alert {
                            // A fatal access_denied (49), in the clear.
                            let _ = tcp.write_all(&[21, 3, 3, 0, 2, 2, 49]).await;
                        } else {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                    });
                }
            });
        };
        if kind == "untrusted" {
            let mode = common::TlsMockMode::UntrustedServerCert;
            common::TlsMockServer::start_at(&pki, mode, there).await;
        } else {
            raw(kind == "alert").await;
        }
        let send = |addresses: Vec<SocketAddr>| {
            let pki = &pki;
            async move {
                let host = Host::new();
                let acts = Arc::clone(&host) as Arc<dyn Acts>;
                let setup = Setup::service(response::pinned(None), acts)
                    .with_resolver(move |_, _| Ok(addresses.clone()));
                let url = format!("https://localhost:{port}");
                let (channel, _guard) = Channel::start(setup, AGENT_ID, &url);
                channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
                let done = common::wait_until(LONG, || !response::results(&channel).is_empty());
                assert!(done.await);
                assert_eq!(response::results(&channel)[0].outcome, Outcome::Done);
                assert_eq!(host.filters(), Filters::Whole);
                let identity = common::secure_fixture(&url, pki).identity;
                let config = build_client_config(pki.trust_anchor_pem.as_bytes(), &identity)
                    .expect("the client's configuration");
                SecureSender::new(config, &url, Duration::from_secs(3))
                    .expect("a sender")
                    .over(Arc::clone(&channel))
                    .send("/v1/agents/heartbeat", b"{}")
                    .await
            }
        };
        let there = SocketAddr::from(there);
        let home_address = SocketAddr::from(([127, 0, 0, 1], port));
        // The mock refuses the unsigned body: the answer is what matters.
        assert!(
            matches!(
                send(vec![there, home_address]).await,
                SendResult::Status(400, _, _)
            ),
            "{kind}: the agent goes on to its server"
        );
        let alone = send(vec![there]).await;
        let expected = match kind {
            "untrusted" => matches!(alone, SendResult::ServerCertFatal(_)),
            "alert" => matches!(alone, SendResult::CertificateAlert(_)),
            _ => matches!(alone, SendResult::Transient(_)),
        };
        assert!(expected, "{kind}: the answer when no address is left");
        // With the server down, a liar is no reason to end.
        home.stop();
        assert!(
            matches!(
                send(vec![there, home_address]).await,
                SendResult::Transient(_)
            ),
            "{kind}: and waits for it when it is down"
        );
    }
}

#[tokio::test]
async fn response_ac_008_a_host_not_isolated_connects_by_name() {
    let names = Names::default();
    let host = Host::new();
    let (channel, _guard) = response::start(names.on(response::setup(None, &host)));
    assert_eq!(channel.route(TIMEOUT).await, None);
    assert_eq!(names.asked.load(Ordering::SeqCst), 0, "nothing is resolved");
}

/// A server given by address has no name to resolve, and no resolver is
/// permitted (§Operational §5).
#[tokio::test]
async fn response_ac_008_a_server_given_by_address_needs_no_resolver() {
    let host = Host::new();
    let setup = Setup::service(response::pinned(None), host.clone() as Arc<dyn Acts>);
    let (channel, _guard) = Channel::start(setup, AGENT_ID, "https://192.0.2.77:9443");
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    let done = common::wait_until(LONG, || !response::results(&channel).is_empty()).await;
    assert!(done);
    assert_eq!(response::results(&channel)[0].outcome, Outcome::Done);
    let Some(Call::Isolate(plan)) = host.calls().first().cloned() else {
        panic!("an isolation: {:#?}", host.calls());
    };
    let server: SocketAddr = "192.0.2.77:9443".parse().unwrap();
    assert_eq!(plan.server, [server]);
    assert_eq!(plan.resolvers, Vec::<std::net::IpAddr>::new());
    assert_eq!(channel.route(TIMEOUT).await, Some(vec![server]));
}

/// The whole path, over loopback: the certificate names `localhost`, the
/// servers are at addresses it does not name, so the name is what TLS
/// verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_ac_008_the_agent_follows_a_server_that_moves_and_not_one_that_lies() {
    let pki = common::generate_test_pki(AGENT_ID);
    let home = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let port: u16 = home
        .base_url
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .expect("a port");
    let at = |last: u8| SocketAddr::from(([127, 0, 0, last], port));
    let isolate = response::answer(&[response::order(1, "isolate")]);
    home.set_answer_body(Arc::new(move |_, _| Some(isolate.clone())));

    let names = Names::default();
    names.say(Some(&[at(1)]));
    let host = Host::new();
    let setup = names.on(Setup::service(
        response::pinned(None),
        host.clone() as Arc<dyn Acts>,
    ));
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&format!("https://localhost:{port}"), &pki);
    config.heartbeat.interval_seconds = 1;
    config.heartbeat.request_timeout_seconds = 8;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(Arc::new(EventRing::new(16))),
        async move {
            let _ = stopped.await;
            Some(Duration::from_secs(10)).into()
        },
        SecureOptions {
            sets: None,
            response: setup,
            power: Arc::default(),
        },
    ));
    let isolated_at = |mock: &common::TlsMockServer| {
        mock.received()
            .iter()
            .filter(|e| response::command_state(e)["isolation"] == "isolated")
            .count()
    };
    assert!(
        common::wait_until(LONG, || isolated_at(&home) >= 2).await,
        "isolated at home"
    );

    // It lies: another server answers there, under a certificate the anchor
    // does not hold. The agent goes on with the one it knows.
    let liar = common::TlsMockServer::start_at(
        &pki,
        common::TlsMockMode::UntrustedServerCert,
        (Ipv4Addr::new(127, 0, 0, 3), port),
    )
    .await;
    names.say(Some(&[at(3)]));
    let before = isolated_at(&home);
    assert!(
        common::wait_until(LONG, || isolated_at(&home) >= before + 2).await,
        "it does not follow the lie"
    );
    assert_eq!(liar.received_count(), 0);
    assert!(!run.is_finished(), "nor does it end");

    // The server moves.
    let away = common::TlsMockServer::start_at(
        &pki,
        common::TlsMockMode::Normal,
        (Ipv4Addr::new(127, 0, 0, 2), port),
    )
    .await;
    names.say(Some(&[at(2)]));
    home.stop();
    assert!(
        common::wait_until(LONG, || isolated_at(&away) >= 2).await,
        "the agent follows it: {:#?}",
        host.calls()
    );
    // And stays there when nothing resolves any more.
    names.say(None);
    let before = isolated_at(&away);
    assert!(common::wait_until(LONG, || isolated_at(&away) >= before + 2).await);

    stop.send(()).expect("stop");
    run.await.expect("join").expect("a stop outcome");
}
