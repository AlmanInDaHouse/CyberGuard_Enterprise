//! `cg-agent --enroll` (SPEC-043 §Operational §2), which the operator runs
//! once, as the agent's account, with the token on standard input. It is kept
//! nowhere: not in a file, an argument or the environment, nor in any line.
//! The server and this one's anchor are the configuration's. It has no log:
//! its one line is its end.

use std::io::{IsTerminal, Read};

use super::process::Credentials;
use super::service::EXIT_WRONG_RIGHTS;
use super::{config, state, Environment, Refusal};
use crate::config::AgentConfig;
use crate::enrollment::EnrolledIdentity;
use crate::errors::EnrollmentError;

/// Far more than a token has.
const TOKEN_LIMIT: u64 = 4_096;

/// Enroll this server with the token that `input` holds, and give the code to
/// end with.
pub fn run(environment: &Environment, input: impl Read + IsTerminal) -> u8 {
    match enroll(environment, input) {
        Ok(agent_id) => {
            println!("cg-agent: enrolled as {agent_id}");
            0
        }
        Err(refusal) => refusal.said(),
    }
}

/// The checks come first, so that a fault does not spend the token.
fn enroll(environment: &Environment, input: impl Read + IsTerminal) -> Result<String, Refusal> {
    let credentials = Credentials::read()?;
    if credentials.is_root() {
        return Err(Refusal::new(
            EXIT_WRONG_RIGHTS,
            "--enroll must not run as root: sudo -u cg-agent cg-agent --enroll",
        ));
    }
    let mut config = config::load(environment)?;
    let _lock = state::take(environment, credentials.user())?;
    if state::is_enrolled(environment)? {
        let identity = environment.identity();
        return Err(EnrollmentError::Persistence(format!(
            "this server is enrolled already; to enroll it again, delete {} first",
            identity.display()
        ))
        .into());
    }
    let token = read_token(input)?;
    if let Some(enrollment) = &mut config.enrollment {
        enrollment.token = Some(token);
    }
    let enrolled = ask(&config)?;
    state::write(environment, &enrolled)?;
    Ok(enrolled.agent_id)
}

/// The token, without the line's end that may follow it.
fn read_token(input: impl Read + IsTerminal) -> Result<String, Refusal> {
    if input.is_terminal() {
        return Err(Refusal::new(
            2,
            "a terminal would show the enrollment token: give it on standard input, by a pipe",
        ));
    }
    let mut token = String::new();
    let read = input.take(TOKEN_LIMIT + 1).read_to_string(&mut token);
    if read.is_err() || token.len() as u64 > TOKEN_LIMIT {
        return Err(Refusal::new(
            2,
            "what standard input holds is not an enrollment token",
        ));
    }
    token.truncate(token.trim_end_matches(['\r', '\n']).len());
    if token.is_empty() {
        return Err(Refusal::new(2, "no enrollment token on standard input"));
    }
    Ok(token)
}

/// Ask the server, by SPEC-002's exchange, and check that what it answers is
/// for this agent's key and id (SPEC-024 Amendment 2026-11-04, item 5).
fn ask(config: &AgentConfig) -> Result<EnrolledIdentity, Refusal> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Refusal::new(1, format!("runtime failed: {e}")))?;
    let enrolled = runtime.block_on(crate::enrollment::enroll(config))?;
    crate::identity::check_consistency(
        &enrolled.client_certificate_pem,
        &enrolled.public_key,
        &enrolled.agent_id,
    )
    .map_err(|e| EnrollmentError::Refused(format!("malformed response: {e}")))?;
    Ok(enrolled)
}
