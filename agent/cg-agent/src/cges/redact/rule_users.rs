//! R5, any program: `user:secret` after a user's switch, and `-p` beside one
//! (SPEC-021 §Data contracts §1).

use super::pass::Pass;
use super::programs::USER_SWITCHES;
use super::shapes::{is_port_map, is_switch, is_user, switch_end, switch_name};
use super::units::{
    every, first, holds, is, is_dash, is_digit, last, lower, one_of, part, starts_at,
};
use super::words::Word;

/// A switch, the word that may be its value, and whether it is curl's.
struct Switch<'w> {
    w: &'w Word,
    /// Where its name ends, or 0.
    end: usize,
    /// The next word of its command, and its place.
    next: Option<(usize, &'w Word)>,
    is_curl: bool,
}

impl<'w> Switch<'w> {
    /// The word that holds its value, and where the value starts in it.
    fn value(&self) -> Option<(&'w Word, usize)> {
        if self.end < self.w.len() {
            return Some((self.w, self.end + 1));
        }
        self.next.map(|(_, next)| (next, 0))
    }

    /// The last letter of curl's `-sSu X` and `-sb X`: letters together, of
    /// which the last one takes the next word.
    fn is_cluster_of(&self, letters: &[u8]) -> bool {
        let u = &self.w.u;
        let is_short = holds(u, 0, is_dash) && !holds(u, 1, is_dash);
        self.is_curl && is_short && self.end == u.len() && one_of(u, self.end - 1, letters)
    }
}

impl Pass<'_> {
    pub fn users(&mut self, words: &[Word]) {
        // -p counts where its command names a user, before it or after it.
        let mut with_user = Vec::new();
        let mut curl = None;
        for (k, w) in words.iter().enumerate() {
            if w.program == "curl" {
                curl = Some(w.next_command);
            }
            if !holds(&w.u, 0, is_dash) && !is(&w.u, 0, b'/') {
                continue;
            }
            let next = words.get(k + 1).filter(|next| next.command == w.command);
            let switch = Switch {
                w,
                end: switch_end(&w.u),
                next: next.map(|next| (k + 1, next)),
                is_curl: curl == Some(w.command),
            };
            if self.user(words, &switch) && !switch.is_curl {
                with_user.push(w.command);
            }
        }
        for (k, w) in words.iter().enumerate() {
            let is_switch = holds(&w.u, 0, is_dash) || is(&w.u, 0, b'/');
            if is_switch && one_of(&w.u, 1, b"pP") && with_user.contains(&w.command) {
                self.beside_user(words, k);
            }
        }
    }

    /// The secret that a user's switch holds, or one of curl's. Returns whether
    /// it names a user.
    fn user(&mut self, words: &[Word], switch: &Switch<'_>) -> bool {
        let u = &switch.w.u;
        let written = switch_name(u);
        let name = lower(written);
        if USER_SWITCHES.contains(&name.as_str()) || switch.is_cluster_of(b"uU") {
            let Some((w, from)) = switch.value() else {
                return false;
            };
            // Another switch, an address or a path names no user:
            // tool /s /u /i:http://h.example/x.txt.
            let is_named = is_user(part(&w.u, from, w.len())) && (from > 0 || !is_switch(&w.u));
            if is_named {
                self.user_and_secret(w, from, switch.is_curl);
            }
            return is_named;
        }
        if !switch.is_curl {
            return false;
        }
        if holds(u, 0, is_dash) && one_of(u, 1, b"uU") && u.len() > 2 {
            self.user_and_secret(switch.w, 2, true);
        } else if is_certificate(written, &name) {
            if let Some((w, from)) = switch.value() {
                let colon = last(&w.u, w.len(), b':').filter(|&colon| colon > from + 1);
                if let Some(colon) = colon {
                    self.hide(w.text(), colon + 1, w.core().1);
                }
            }
        } else if switch.is_cluster_of(b"b") || name == "cookie" {
            if let (true, Some((k, _))) = (switch.end == u.len(), switch.next) {
                self.hide_word_by_place(words, k);
            }
        }
        false
    }

    /// `user:secret`, from `from` on.
    fn user_and_secret(&mut self, w: &Word, from: usize, is_curl: bool) {
        let u = &w.u[..];
        let to = w.core().1;
        let Some(colon) = first(u, from, b':').filter(|&colon| colon < to) else {
            return;
        };
        let is_path = is(u, colon + 1, b'\\') && colon == from + 1;
        if starts_at(u, colon, "://") || is_path {
            return;
        }
        if colon + 1 == to {
            // A user alone is a token.
            if is_curl {
                self.hide(w.text(), from, colon);
            }
        } else if is_curl || !every(&u[colon + 1..to], is_digit) {
            self.hide_part(w, colon + 1, to);
        }
    }

    /// `-p`, `-pX` or `-p:X` in word `k`, beside a user. A port stays.
    fn beside_user(&mut self, words: &[Word], k: usize) {
        let w = &words[k];
        let u = &w.u[..];
        if u.len() == 2 {
            let next = words.get(k + 1).filter(|next| next.command == w.command);
            if next.is_some_and(|next| !is_port_map(&next.u)) {
                self.hide_word_by_place(words, k + 1);
            }
            return;
        }
        let has_sign = one_of(u, 2, b":=");
        let from = if has_sign { 3 } else { 2 };
        // -path is another switch.
        let is_value = has_sign || switch_end(u) == 0;
        if is_value && !is_port_map(part(u, from, w.core().1)) {
            self.hide_value(w, from);
        }
    }
}

/// curl's `-E`, `--cert` and `--proxy-cert`, whose value may end in `:X`.
fn is_certificate(written: &[u16], name: &str) -> bool {
    let is_short = written.len() == 1 && is(written, 0, b'E');
    is_short || matches!(name, "cert" | "proxy-cert")
}
