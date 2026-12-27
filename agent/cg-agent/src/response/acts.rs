//! What Windows does of the response channel's orders: the installed
//! service's acts, and a console's, which is a kill alone (SPEC-037
//! §Operational §5, §7 and §8).
//!
//! A failure's word is the report's; its Windows code is a line of the
//! agent's log, with the step it failed at and no path (§Operational §11).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use super::filters::{self, Filter};
use super::wsl_policy::Registry;
use super::{
    adapters, kill, resolvers, wfp, wsl, Acts, Detail, Ending, Filters, KillTarget, NotInstalled,
    Plan, Refusal,
};
use crate::paths::DevicePathMap;

/// The acts of the installed service.
pub struct InstalledActs {
    paths: DevicePathMap,
    /// Why the filters could not be read last time, so that a reading before
    /// every POST logs a failure once.
    unread: Mutex<Option<Refusal>>,
    wsl: Arc<Registry>,
}

impl Default for InstalledActs {
    fn default() -> Self {
        Self::new()
    }
}

impl InstalledActs {
    /// The drives are read here, at the agent's start, as those its Launches
    /// are rendered with are.
    pub fn new() -> Self {
        InstalledActs {
            paths: DevicePathMap::from_system(),
            unread: Mutex::new(None),
            wsl: Arc::new(Registry::of_this_host()),
        }
    }
}

/// A set for the program this process runs.
fn for_this_program(set: impl FnOnce(&[u8]) -> Vec<Filter>) -> Result<Vec<Filter>, Refusal> {
    let path = std::env::current_exe().map_err(|e| Refusal {
        step: "find the agent's executable",
        code: e.raw_os_error().unwrap_or_default() as u32,
    })?;
    Ok(set(&wfp::application(&path)?))
}

/// The report's word for a change Windows refused, whose cause is logged.
fn refused(refusal: Refusal) -> Detail {
    let Refusal { step, code } = refusal;
    tracing::error!(
        step,
        code,
        "the filtering platform refused a change of the isolation"
    );
    Detail::FilteringPlatform
}

impl Acts for InstalledActs {
    fn filters(&self) -> Filters {
        let mut unread = self
            .unread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match wfp::read() {
            Ok(found) => {
                *unread = None;
                filters::reading(&found)
            }
            Err(refusal) => {
                if unread.replace(refusal) != Some(refusal) {
                    let Refusal { step, code } = refusal;
                    tracing::warn!(step, code, "the isolation's filters could not be read");
                }
                Filters::Unknown
            }
        }
    }

    fn resolvers(&self) -> Vec<IpAddr> {
        resolvers::of_this_host().unwrap_or_else(|code| {
            // The agent still has the addresses it recorded.
            tracing::warn!(code, "the host's resolvers could not be read");
            Vec::new()
        })
    }

    fn isolate(&self, plan: &Plan) -> Result<(), Detail> {
        let adapters = adapters::to(&plan.server);
        let own = adapters::own_addresses();
        for_this_program(|program| filters::set(plan, program, &adapters, own))
            .and_then(|set| wfp::apply(&set))
            .map_err(refused)
    }

    fn replace_server(&self, server: &[SocketAddr]) -> Result<(), Detail> {
        let adapters = adapters::to(server);
        for_this_program(|program| filters::server(server, program, &adapters))
            .and_then(|permits| wfp::replace_server(&permits))
            .map_err(refused)
    }

    fn release(&self) -> Result<(), Detail> {
        wfp::remove().map_err(refused)
    }

    fn wsl(&self) -> Option<Arc<dyn wsl::Policy>> {
        Some(Arc::clone(&self.wsl) as Arc<dyn wsl::Policy>)
    }

    fn is_behind(&self, address: SocketAddr) -> Option<bool> {
        match adapters::is_behind(address) {
            Ok(behind) => Some(behind),
            Err(code) => {
                tracing::warn!(code, "where the server is could not be read");
                None
            }
        }
    }

    fn kill(&self, target: &KillTarget) -> Ending {
        kill::kill(target, &self.paths)
    }
}

/// A console's: it ends a process and nothing else, so that no run on a
/// developer's machine reaches its filters, not even to read them.
pub struct ConsoleActs {
    paths: DevicePathMap,
}

impl Default for ConsoleActs {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleActs {
    pub fn new() -> Self {
        ConsoleActs {
            paths: DevicePathMap::from_system(),
        }
    }
}

impl Acts for ConsoleActs {
    fn filters(&self) -> Filters {
        NotInstalled.filters()
    }

    fn resolvers(&self) -> Vec<IpAddr> {
        NotInstalled.resolvers()
    }

    fn isolate(&self, plan: &Plan) -> Result<(), Detail> {
        NotInstalled.isolate(plan)
    }

    fn replace_server(&self, server: &[SocketAddr]) -> Result<(), Detail> {
        NotInstalled.replace_server(server)
    }

    fn release(&self) -> Result<(), Detail> {
        NotInstalled.release()
    }

    fn wsl(&self) -> Option<Arc<dyn wsl::Policy>> {
        NotInstalled.wsl()
    }

    fn is_behind(&self, address: SocketAddr) -> Option<bool> {
        NotInstalled.is_behind(address)
    }

    fn kill(&self, target: &KillTarget) -> Ending {
        kill::kill(target, &self.paths)
    }
}
