//! R2, the secret in a URL or in `user:secret@host`, and R3, a token known by
//! its shape (SPEC-021 §Data contracts §1).

use super::pass::Pass;
use super::shapes::{is_port, is_switch, switch_end};
use super::units::{
    before, every, find, find_any_case, first, holds, is, is_blank, is_dash, is_digit,
    is_hex_digit, is_letter, is_letter_or_digit, is_lone_word, is_name_character, is_slash, last,
    lower, one_of, part, skip, starts_at, within,
};
use super::values::OpenQuotes;
use super::words::{Text, Word};

// --- R2 ------------------------------------------------------------------------------------

/// Units from which a user alone, in a scheme that is not the web's, is a token.
const TOKEN_USER: usize = 20;

/// Schemes of a word `user:name@host` that is no secret.
const MAIL: &[&str] = &["mailto", "sip", "sips", "smtp"];

/// An address whose path is itself the secret: after `path` and `kept` parts
/// that end in `ends`.
struct Hook {
    host: &'static str,
    path: &'static str,
    kept: usize,
    ends: u8,
}

const HOOKS: &[Hook] = &[
    Hook {
        host: "hooks.slack.com",
        path: "/services/",
        kept: 2,
        ends: b'/',
    },
    Hook {
        host: "discord.com",
        path: "/api/webhooks/",
        kept: 1,
        ends: b'/',
    },
    Hook {
        host: "discordapp.com",
        path: "/api/webhooks/",
        kept: 1,
        ends: b'/',
    },
    Hook {
        host: "api.telegram.org",
        path: "/bot",
        kept: 1,
        ends: b':',
    },
];

fn is_token_character(x: u16) -> bool {
    is_letter_or_digit(x) || within(x, b"-_")
}

/// Where a URL stands in a word: its scheme, its authority, and its end.
struct Url {
    scheme: usize,
    sign: usize,
    authority: usize,
    /// The first `/`, `?` or `#` after the authority, or the URL's end.
    path: usize,
    end: usize,
}

impl Pass<'_> {
    pub fn urls(&mut self, w: &Word) {
        let u = &w.u[..];
        if find(u, 0, "://").is_none() {
            self.user_at_host(w);
            return;
        }
        // The operators that end the word's command are no part of the address.
        let mut end = u.len();
        while end > 0 && w.has_operator(end - 1) {
            end -= 1;
        }
        let quotes = OpenQuotes::of(u);
        let mut from = 0;
        while let Some(sign) = find(u, from, "://") {
            from = sign + 3;
            let is_scheme = |x: &&u16| is_letter_or_digit(**x) || within(**x, b"+-");
            let scheme = sign - u[..sign].iter().rev().take_while(is_scheme).count();
            if scheme == sign {
                continue;
            }
            let ends = |i: &usize| holds(u, *i, is_blank) || quotes.closes(u, *i, scheme);
            let url = Url {
                scheme,
                sign,
                authority: from,
                path: (from..end)
                    .find(|i| one_of(u, *i, b"/?#") || ends(i))
                    .unwrap_or(end),
                end: (from..end).find(ends).unwrap_or(end),
            };
            self.url(w, &url, end);
            self.hook(w, &url);
            from = url.path;
        }
    }

    /// The secret in the authority of a URL, in a word that ends at `end`.
    fn url(&mut self, w: &Word, url: &Url, end: usize) {
        let u = &w.u[..];
        let (a, z) = (url.authority, url.path);
        let authority = &u[..z];
        // The colons of an address in brackets are its own.
        let host = if is(u, a, b'[') {
            first(authority, a, b']').unwrap_or(z)
        } else {
            a
        };
        let colon = first(authority, host, b':');
        let at = last(authority, z, b'@').filter(|&at| at >= a);
        let no_port = colon.filter(|&colon| !is_port(&authority[colon + 1..]));
        if url.end == end && self.is_cut_at(w.text(), u.len()) && (z == end || no_port.is_some()) {
            // Open where the line was cut.
            self.hide(w.text(), colon.map_or(a, |colon| colon + 1), end);
        }
        match (at, colon) {
            (Some(at), Some(colon)) if colon + 1 < at => self.hide(w.text(), colon + 1, at),
            // A user alone is a token.
            (Some(at), Some(colon)) if colon + 1 == at => self.hide(w.text(), a, colon),
            (Some(at), _) => {
                let scheme = lower(&u[url.scheme..url.sign]);
                let is_web = matches!(scheme.as_str(), "http" | "https");
                if is_web || at - a >= TOKEN_USER {
                    self.hide(w.text(), a, at);
                }
            }
            (None, _) => {
                if let Some(colon) = no_port {
                    // A password that holds a / a ? or a #.
                    let far = last(u, url.end, b'@').filter(|&far| far > z);
                    self.hide(w.text(), colon + 1, far.unwrap_or(z));
                }
            }
        }
    }

    /// An address that is itself a secret: the part of its path that holds the
    /// token.
    fn hook(&mut self, w: &Word, url: &Url) {
        let u = &w.u[..];
        let host = lower(&u[url.authority..url.path]);
        let is_hook = |hook: &&Hook| hook.host == host && starts_at(u, url.path, hook.path);
        let Some(hook) = HOOKS.iter().find(is_hook) else {
            return;
        };
        let mut from = url.path + hook.path.len();
        for _ in 0..hook.kept {
            let Some(end) = first(u, from, hook.ends) else {
                return;
            };
            from = end + 1;
        }
        self.hide(w.text(), from, skip(u, from, is_token_character));
    }

    /// `d/bob:X@host`: a word that is a user, a secret and a host, without a
    /// scheme.
    fn user_at_host(&mut self, w: &Word) {
        let u = &w.u[..];
        let (Some(colon), Some(at)) = (first(u, 0, b':'), last(u, u.len(), b'@')) else {
            return;
        };
        let is_other = holds(u, 0, is_dash) || is(u, 0, b'/') || !every(u, |x| !is_blank(x));
        if colon == 0 || at <= colon + 1 || at + 1 == u.len() || is_other {
            return;
        }
        let user = &u[..colon];
        let is_user = every(user, |x| is_name_character(x) || is_slash(x));
        // h:5000/image@sha256, C:\a@b
        let digits = skip(u, colon + 1, is_digit);
        let is_place = holds(u, colon + 1, is_slash) || (digits > colon + 1 && is(u, digits, b'/'));
        if is_user && !MAIL.contains(&lower(user).as_str()) && !is_place {
            self.hide(w.text(), colon + 1, at);
        }
    }
}

// --- R3 ------------------------------------------------------------------------------------

/// How a token begins, how many characters follow at least, and whether a dot
/// is one of them.
const SHAPES: &[(&str, usize, bool)] = &[
    ("eyJ", 10, true),
    ("AKIA", 16, false),
    ("ASIA", 16, false),
    ("ghp_", 16, false),
    ("gho_", 16, false),
    ("ghu_", 16, false),
    ("ghs_", 16, false),
    ("ghr_", 16, false),
    ("github_pat_", 16, false),
    ("glpat-", 16, false),
    ("sk-", 16, false),
    ("pypi-", 16, false),
    ("ya29.", 16, true),
    ("xoxa-", 10, false),
    ("xoxb-", 10, false),
    ("xoxe-", 10, false),
    ("xoxo-", 10, false),
    ("xoxp-", 10, false),
    ("xoxr-", 10, false),
    ("xoxs-", 10, false),
    ("xapp-", 10, false),
    ("sk_live_", 10, false),
    ("sk_test_", 10, false),
    ("rk_live_", 10, false),
    ("AGE-SECRET-KEY-", 10, false),
    ("hvs.", 20, true),
    ("AIza", 30, false),
    ("npm_", 30, false),
    ("hf_", 30, false),
    ("SG.", 30, true),
];

/// Between `-----BEGIN` and `PRIVATE KEY`, and from there to the dashes, at
/// most.
const KEY_NAME: usize = 40;
const KEY_WORDS: usize = 20;

impl Pass<'_> {
    pub fn shapes(&mut self, t: Text<'_>) {
        let u = t.u;
        // A switch's name is no token.
        let mut i = switch_end(u);
        while i < u.len() {
            let is_apart = || !holds(u, before(i), is_letter_or_digit) || is_after_escape(u, i);
            let starts = holds(u, i, is_letter) && is_apart();
            let end = if starts { self.token_end(t, i) } else { None };
            if let Some(end) = end {
                self.hide(t, i, end);
            }
            i = end.unwrap_or(i + 1);
        }
    }

    /// Where the token ends that starts at `i`, if one does.
    fn token_end(&self, t: Text<'_>, i: usize) -> Option<usize> {
        SHAPES.iter().find_map(|&(prefix, least, dots)| {
            if !starts_at(t.u, i, prefix) {
                return None;
            }
            let from = i + prefix.len();
            let is_part = |x| is_token_character(x) || (dots && within(x, b"."));
            let end = skip(t.u, from, is_part);
            let is_open = end == t.u.len() && self.is_cut_at(t, end);
            (end - from >= least || is_open).then_some(end)
        })
    }

    /// From the end of a private key's first line, as far as it can be a key's:
    /// up to its last line.
    pub fn private_keys(&mut self, t: Text<'_>) {
        let u = t.u;
        let mut next = 0;
        while let Some(begin) = find(u, next, "-----BEGIN ") {
            next = begin + "-----BEGIN ".len();
            let Some(name) = find(u, begin, "PRIVATE KEY") else {
                return;
            };
            let Some(dashes) = find(u, name, "-----") else {
                return;
            };
            if name - begin > KEY_NAME || dashes - name > KEY_WORDS {
                continue;
            }
            let from = dashes + "-----".len();
            let is_key = |x| is_letter_or_digit(x) || is_blank(x) || within(x, b"+/=\\:,-");
            let mut to = from;
            while u.get(to).is_some_and(|&x| is_key(x)) && !starts_at(u, to, "-----END") {
                if is(u, to, b'\n') && !is_key_line(u, to + 1) {
                    break;
                }
                to += 1;
            }
            let from = skip(&u[..to], from, is_blank);
            while to > from && holds(u, to - 1, is_blank) {
                to -= 1;
            }
            self.hide(t, from, to);
        }
    }

    /// `Bearer X` and `Basic X`, whatever comes before them.
    pub fn schemes(&mut self, words: &[Word], own: usize) {
        for (k, w) in words.iter().enumerate().skip(own) {
            for (scheme, least) in [("bearer", 1), ("basic", 16)] {
                let mut from = 0;
                while let Some(at) = find_any_case(&w.u, from, scheme) {
                    from = at + scheme.len();
                    let is_part = |x| is_letter_or_digit(x) || within(x, b"-_.");
                    if !w.u.get(before(at)).is_some_and(|&x| is_part(x)) {
                        self.credential(words, k, from, least);
                    }
                }
            }
        }
    }

    /// The run of base64 after a scheme that ends at `from` of word `k`, there
    /// or in the next word, when it has `least` characters.
    fn credential(&mut self, words: &[Word], k: usize, from: usize, least: usize) {
        let w = &words[k];
        let (w, from) = if from < w.len() {
            if !holds(&w.u, from, is_blank) {
                return;
            }
            (w, from)
        } else {
            match words.get(k + 1) {
                Some(next) if !w.ends_command() && !is_switch(&next.u) => (next, 0),
                _ => return,
            }
        };
        let from = skip(&w.u, from, |x| is_blank(x) && x != u16::from(b'\n'));
        let to = skip(&w.u, from, |x| {
            is_letter_or_digit(x) || within(x, b"+/-_.~=")
        });
        if to - from >= least {
            self.hide(w.text(), from, to);
        }
    }
}

/// Whether the line at `i` can be one of a key: a word alone, or a header as
/// `Proc-Type: 4,ENCRYPTED`. A command with its arguments is none.
fn is_key_line(u: &[u16], i: usize) -> bool {
    let line = part(u, i, first(u, i, b'\n').unwrap_or(u.len()));
    let end = skip(line, skip(line, 0, is_blank), |x| !is_blank(x));
    is_lone_word(line) || is(line, before(end), b':')
}

/// What stands before `i` is `%20` or `\n`, and no part of a word.
fn is_after_escape(u: &[u16], i: usize) -> bool {
    let back = |n: usize| i.wrapping_sub(n);
    let is_control = is(u, back(2), b'\\') && one_of(u, back(1), b"nrt");
    let is_hex = |n| holds(u, back(n), is_hex_digit);
    is_control || (is(u, back(3), b'%') && is_hex(2) && is_hex(1))
}
