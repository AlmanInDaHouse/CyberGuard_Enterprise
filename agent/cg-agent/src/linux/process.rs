//! Who this process runs as (SPEC-043 §Operational §1, check 1), as the
//! kernel says in `/proc/self/status`.

use super::Refusal;

const STATUS: &str = "/proc/self/status";

/// The process's users and capabilities.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Credentials {
    /// The real one, the effective, the saved and the file system's.
    users: [u32; 4],
    /// Every capability of the four sets that it holds. The bounding set is
    /// not one of them: it only says what could be had.
    capabilities: u64,
}

impl Credentials {
    /// This process's. Code 1 when they cannot be read.
    pub(super) fn read() -> Result<Self, Refusal> {
        let text = std::fs::read_to_string(STATUS).map_err(|e| e.to_string());
        text.and_then(|text| Self::parse(&text).ok_or_else(|| "it has another form".to_string()))
            .map_err(|reason| Refusal::new(1, format!("cannot read {STATUS}: {reason}")))
    }

    fn parse(status: &str) -> Option<Self> {
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        };
        let mut users = [0; 4];
        let mut words = field("Uid")?.split_whitespace();
        for user in &mut users {
            *user = words.next()?.parse().ok()?;
        }
        let mut capabilities = 0;
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            capabilities |= u64::from_str_radix(field(set)?.trim(), 16).ok()?;
        }
        Some(Credentials {
            users,
            capabilities,
        })
    }

    pub(super) fn is_root(&self) -> bool {
        self.users.contains(&0)
    }

    pub(super) fn holds_a_capability(&self) -> bool {
        self.capabilities != 0
    }

    /// The user whose files it makes.
    pub(super) fn user(&self) -> u32 {
        self.users[3]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(users: &str, inherited: &str, effective: &str) -> String {
        format!(
            "Name:\tcg-agent\nUmask:\t0077\nPid:\t812\nUid:\t{users}\nGid:\t997\t997\t997\t997\n\
             CapInh:\t{inherited}\nCapPrm:\t{effective}\nCapEff:\t{effective}\n\
             CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n"
        )
    }

    /// linux_ac_002, check 1: an ordinary user whose bounding set is whole
    /// holds nothing; any of the four users that is root is root; and a
    /// capability of any set is one.
    #[test]
    fn linux_ac_002_the_users_and_the_capabilities() {
        const NONE: &str = "0000000000000000";
        let read = |users, inherited, effective| {
            let credentials = Credentials::parse(&status(users, inherited, effective));
            let credentials = credentials.expect("the kernel's form");
            (credentials.is_root(), credentials.holds_a_capability())
        };
        assert_eq!(read("998\t998\t998\t998", NONE, NONE), (false, false));
        assert_eq!(read("998\t998\t0\t998", NONE, NONE), (true, false));
        assert_eq!(read("998\t0\t0\t0", NONE, NONE), (true, false));
        assert_eq!(
            read("998\t998\t998\t998", "0000000000000400", NONE),
            (false, true)
        );
        assert_eq!(
            read("998\t998\t998\t998", NONE, "000001ffffffffff"),
            (false, true)
        );
        assert_eq!(Credentials::parse("Name:\tcg-agent\n"), None);
        assert_eq!(
            Credentials::parse(&status("998\t998", NONE, NONE)),
            None,
            "two users"
        );
    }

    #[test]
    fn linux_ac_002_this_process_has_an_answer() {
        let owner = std::os::unix::fs::MetadataExt::uid(
            &std::fs::metadata("/proc/self").expect("/proc/self"),
        );
        let credentials = Credentials::read().expect("the kernel's form");
        assert_eq!(credentials.user(), owner);
    }
}
