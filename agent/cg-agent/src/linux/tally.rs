//! What the log says of the journal (SPEC-043 §Operational §9): counts, and
//! never a line, a part of one, an account or an address.

use super::reader::Counts;

/// What the log has said, so that it says each thing once.
pub struct Tally {
    said: Counts,
    /// The uses of sudo that were not told, by the last check.
    untold: u64,
    untold_said: u64,
    accounts_read: bool,
}

impl Default for Tally {
    fn default() -> Self {
        Tally {
            said: Counts::default(),
            untold: 0,
            untold_said: 0,
            accounts_read: true,
        }
    }
}

impl Tally {
    /// Once a minute: say what gave no event, when it has grown, and how many
    /// uses of sudo were not told.
    pub fn check(&mut self, counts: Counts) {
        let grew = counts.not_theirs > self.said.not_theirs
            || counts.not_read > self.said.not_read
            || counts.too_long > self.said.too_long;
        if grew {
            tracing::info!(
                not_sshds_nor_sudos = counts.not_theirs,
                not_read = counts.not_read,
                too_long = counts.too_long,
                session_ends = counts.session_ends,
                "lines of the journal that gave no event"
            );
            self.said = counts;
        }
        // One use writes both lines, and a check can fall between them: what
        // two checks in a row miss was not told.
        let untold = counts.sudo_accepted.saturating_sub(counts.sudo_sessions);
        let missed = untold.min(self.untold);
        if missed > self.untold_said {
            tracing::warn!(
                uses = missed,
                "uses of sudo were not told: pam_unix is not in sudo's sessions, or PAM's lines \
                 came without sudo's path, or a user loaded a library in sudo that writes its line"
            );
            self.untold_said = missed;
        }
        self.untold = untold;
    }

    /// Say that the list of accounts cannot be read, or that it can again.
    pub fn accounts(&mut self, read: bool) {
        if std::mem::replace(&mut self.accounts_read, read) == read {
            return;
        }
        if read {
            tracing::info!("the list of accounts can be read again");
        } else {
            tracing::warn!("the list of accounts cannot be read; the events name nobody");
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::test_log::capture;

    const NO_EVENT: &str = "lines of the journal that gave no event";

    /// What `counts`, one a minute, make the log say at each.
    fn said(counts: &[Counts]) -> Vec<Vec<Value>> {
        let mut tally = Tally::default();
        counts
            .iter()
            .map(|counts| capture(|| tally.check(*counts)).1)
            .collect()
    }

    fn of_sudo(sudo_accepted: u64, sudo_sessions: u64) -> Counts {
        Counts {
            sudo_accepted,
            sudo_sessions,
            ..Counts::default()
        }
    }

    /// A line when one of the three has grown, with the totals. The ends of
    /// sessions stand beside them and make no line by themselves (Amendment
    /// 2027-01-01, item 2), and nor do the counts of sudo.
    #[test]
    fn linux_ac_010_the_log_counts_what_grows() {
        let none = Counts::default();
        let grows = [
            Counts {
                not_theirs: 1,
                ..none
            },
            Counts {
                not_read: 1,
                ..none
            },
            Counts {
                too_long: 1,
                ..none
            },
        ];
        for counts in grows {
            let lines = said(&[none, counts, counts]);
            assert_eq!(lines[0], Vec::<Value>::new());
            assert_eq!(lines[1].len(), 1, "{counts:?}");
            assert_eq!(lines[1][0]["level"], "INFO");
            assert_eq!(lines[1][0]["fields"]["message"], NO_EVENT);
            assert_eq!(lines[2], Vec::<Value>::new(), "it has not grown");
        }
        let all = Counts {
            not_theirs: 5,
            session_ends: 4,
            not_read: 3,
            too_long: 2,
            ..none
        };
        let more = Counts {
            not_theirs: 6,
            ..all
        };
        let lines = said(&[all, more]);
        for (line, not_theirs) in lines.iter().zip([5, 6]) {
            let fields = &line[0]["fields"];
            assert_eq!(fields["not_sshds_nor_sudos"], not_theirs);
            assert_eq!(fields["session_ends"], 4);
            assert_eq!(fields["not_read"], 3);
            assert_eq!(fields["too_long"], 2);
        }
        let quiet = Counts {
            session_ends: 9,
            ..of_sudo(3, 3)
        };
        assert_eq!(said(&[quiet]), [Vec::<Value>::new()]);
    }

    /// sudo's own lines outnumber PAM's sessions in two checks in a row: the
    /// two lines of one use may fall on either side of one check.
    #[test]
    fn linux_ac_010_the_uses_of_sudo_that_were_not_told() {
        let uses = |checks: &[Counts]| -> Vec<Option<(u64, String)>> {
            said(checks)
                .iter()
                .map(|lines| {
                    assert!(lines.len() <= 1, "{lines:?}");
                    let line = lines.first()?;
                    assert_eq!(line["level"], "WARN");
                    let fields = &line["fields"];
                    let text = fields["message"].as_str().expect("a message");
                    Some((fields["uses"].as_u64()?, text.to_string()))
                })
                .collect()
        };
        let counts = |lines: Vec<Option<(u64, String)>>| -> Vec<Option<u64>> {
            lines.into_iter().map(|line| Some(line?.0)).collect()
        };
        assert_eq!(
            counts(uses(&[of_sudo(1, 0), of_sudo(1, 1), of_sudo(2, 1)])),
            [None, None, None],
            "one use between two checks"
        );
        assert_eq!(
            counts(uses(&[of_sudo(2, 0), of_sudo(3, 0), of_sudo(3, 0)])),
            [None, Some(2), Some(3)],
            "the ones that two checks saw"
        );
        assert_eq!(
            counts(uses(&[
                of_sudo(1, 0),
                of_sudo(1, 0),
                of_sudo(1, 0),
                of_sudo(5, 4)
            ])),
            [None, Some(1), None, None],
            "once"
        );
        assert_eq!(
            counts(uses(&[of_sudo(1, 3), of_sudo(1, 3)])),
            [None, None],
            "more sessions than lines"
        );
        let told = uses(&[of_sudo(1, 0), of_sudo(1, 0)]);
        let (_, text) = told[1].as_ref().expect("a line");
        for cause in ["pam_unix", "path", "library"] {
            assert!(text.contains(cause), "{cause}: {text}");
        }
    }

    #[test]
    fn linux_ac_010_the_log_says_when_it_cannot_read_the_accounts() {
        let mut tally = Tally::default();
        let lines: Vec<_> = [true, false, false, true, true, false]
            .into_iter()
            .map(|read| {
                let (_, lines) = capture(|| tally.accounts(read));
                lines
                    .first()
                    .map(|line| line["level"].as_str().expect("a level").to_string())
            })
            .collect();
        let of = |level: &str| Some(level.to_string());
        assert_eq!(
            lines,
            [None, of("WARN"), None, of("INFO"), None, of("WARN")]
        );
    }
}
