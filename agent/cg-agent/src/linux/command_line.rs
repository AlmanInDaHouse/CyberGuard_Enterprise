//! What a release of the agent for Linux can be asked (SPEC-043 Amendment
//! 2027-01-01, item 9): to run as the service or to enroll, and nothing else.
//! The console's run, which takes its configuration from any file and with no
//! guard, is a debug build's alone.

use super::{enroll, service, Environment, Refusal};

const USAGE: &str = "\
CyberGuard endpoint agent

Usage: cg-agent <--service | --enroll>

Options:
      --service  Run as the service; only systemd starts it
      --enroll   Enroll this server with the token on standard input, as the agent's account, and exit
  -h, --help     Print help
  -V, --version  Print version";

/// Do what the command line asks, and give the code to end with.
pub fn run() -> u8 {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let [argument] = arguments.as_slice() else {
        return refused();
    };
    match argument.to_str() {
        Some("--service") => service::run(&Environment::system()),
        Some("--enroll") => enroll::run(&Environment::system(), std::io::stdin()),
        Some("--version" | "-V") => {
            println!("cg-agent {}", crate::AGENT_VERSION);
            0
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            0
        }
        _ => refused(),
    }
}

fn refused() -> u8 {
    Refusal::new(
        2,
        "it runs with --service, which only systemd gives it, or with --enroll, and with nothing else",
    )
    .said()
}
