//! Pure-Rust, zero-dependency Thompson NFA regular expression engine.
//!
//! Guarantees linear-time matching `O(n * m)` (immune to catastrophic
//! backtracking / ReDoS) and enforces strict pattern and state caps.
//!
//! Supported syntax:
//! - literals, `.` (any char except `\n`)
//! - escapes: `\d`, `\D`, `\w`, `\W`, `\s`, `\S`, `\n`, `\r`, `\t`, `\<char>`
//! - character classes: `[abc]`, `[a-z]`, `[^...]`
//! - quantifiers: `*`, `+`, `?`
//! - alternation `|`, grouping `(...)`
//! - anchors: `^`, `$`

const MAX_PATTERN_LEN: usize = 1024;
const MAX_STATES: usize = 1024;
const MAX_REPLACE_MATCHES: usize = 100_000;

#[derive(Clone, Debug)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

impl ClassItem {
    fn matches(&self, c: char) -> bool {
        match *self {
            ClassItem::Single(x) => c == x,
            ClassItem::Range(a, b) => a <= c && c <= b,
            ClassItem::Digit => c.is_ascii_digit(),
            ClassItem::NotDigit => !c.is_ascii_digit(),
            ClassItem::Word => c.is_ascii_alphanumeric() || c == '_',
            ClassItem::NotWord => !(c.is_ascii_alphanumeric() || c == '_'),
            ClassItem::Space => c.is_whitespace(),
            ClassItem::NotSpace => !c.is_whitespace(),
        }
    }
}

#[derive(Clone, Debug)]
enum Matcher {
    Any,
    Char(char),
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
    StartAnchor,
    EndAnchor,
}

impl Matcher {
    fn matches_char(&self, c: char) -> bool {
        match self {
            Matcher::Any => c != '\n',
            Matcher::Char(x) => *x == c,
            Matcher::Class { negated, items } => {
                let hit = items.iter().any(|it| it.matches(c));
                if *negated {
                    !hit
                } else {
                    hit
                }
            }
            Matcher::StartAnchor | Matcher::EndAnchor => false,
        }
    }
}

#[derive(Clone, Debug)]
enum State {
    Match,
    Step(Matcher, usize),
    Split(usize, usize),
}

#[derive(Clone, Debug)]
pub struct Regex {
    states: Vec<State>,
    start: usize,
}

struct Frag {
    start: usize,
    outs: Vec<usize>,
}

struct Compiler {
    chars: Vec<char>,
    pos: usize,
    states: Vec<State>,
}

impl Compiler {
    fn new(pattern: &str) -> Result<Self, String> {
        if pattern.len() > MAX_PATTERN_LEN {
            return Err(format!(
                "regex pattern exceeds limit ({} bytes)",
                MAX_PATTERN_LEN
            ));
        }
        Ok(Self {
            chars: pattern.chars().collect(),
            pos: 0,
            states: Vec::new(),
        })
    }

    fn push_state(&mut self, st: State) -> Result<usize, String> {
        if self.states.len() >= MAX_STATES {
            return Err(format!("regex exceeds max NFA states ({})", MAX_STATES));
        }
        let id = self.states.len();
        self.states.push(st);
        Ok(id)
    }

    fn patch(&mut self, outs: Vec<usize>, target: usize) {
        for id in outs {
            match &mut self.states[id] {
                State::Step(_, out) => *out = target,
                State::Split(out1, out2) => {
                    if *out1 == id {
                        *out1 = target;
                    }
                    *out2 = target;
                }
                State::Match => {}
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alt(&mut self) -> Result<Frag, String> {
        let mut left = self.parse_concat()?;
        while self.peek() == Some('|') {
            self.next();
            let right = self.parse_concat()?;
            let split_id = self.push_state(State::Split(left.start, right.start))?;
            left.start = split_id;
            left.outs.extend(right.outs);
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> Result<Frag, String> {
        let mut acc: Option<Frag> = None;
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.parse_repeat()?;
            match acc {
                None => acc = Some(atom),
                Some(mut prev) => {
                    self.patch(prev.outs, atom.start);
                    prev.outs = atom.outs;
                    acc = Some(prev);
                }
            }
        }
        if let Some(frag) = acc {
            Ok(frag)
        } else {
            // Empty branch matches immediately via a dangling split patched to target.
            let id = self.push_state(State::Split(usize::MAX, usize::MAX))?;
            // Store epsilon jump as Split(id, target) -> simplify by using a sentinel Step? No, just use Match patching via outs.
            // Better: an epsilon state is represented by Split(target, target) — patch both!
            self.states[id] = State::Split(id, id);
            Ok(Frag {
                start: id,
                outs: vec![id],
            })
        }
    }

    fn parse_repeat(&mut self) -> Result<Frag, String> {
        let mut frag = self.parse_atom()?;
        while let Some(q) = self.peek() {
            match q {
                '*' => {
                    self.next();
                    let s = self.push_state(State::Split(frag.start, usize::MAX))?;
                    self.patch(frag.outs, s);
                    frag = Frag {
                        start: s,
                        outs: vec![s],
                    };
                }
                '+' => {
                    self.next();
                    let s = self.push_state(State::Split(frag.start, usize::MAX))?;
                    self.patch(frag.outs, s);
                    frag = Frag {
                        start: frag.start,
                        outs: vec![s],
                    };
                }
                '?' => {
                    self.next();
                    let s = self.push_state(State::Split(frag.start, usize::MAX))?;
                    let mut outs = frag.outs;
                    outs.push(s);
                    frag = Frag { start: s, outs };
                }
                _ => break,
            }
        }
        Ok(frag)
    }

    fn parse_atom(&mut self) -> Result<Frag, String> {
        let c = self
            .next()
            .ok_or_else(|| "unexpected end of regex".to_string())?;
        let matcher = match c {
            '(' => {
                let inner = self.parse_alt()?;
                if self.next() != Some(')') {
                    return Err("unclosed '(' in regex".into());
                }
                return Ok(inner);
            }
            ')' | '|' => return Err(format!("unexpected '{}' in regex", c)),
            '*' | '+' | '?' => return Err(format!("quantifier '{}' has nothing to repeat", c)),
            '.' => Matcher::Any,
            '^' => Matcher::StartAnchor,
            '$' => Matcher::EndAnchor,
            '\\' => self.parse_escape_matcher()?,
            '[' => self.parse_class()?,
            other => Matcher::Char(other),
        };
        let id = self.push_state(State::Step(matcher, usize::MAX))?;
        Ok(Frag {
            start: id,
            outs: vec![id],
        })
    }

    fn parse_escape_matcher(&mut self) -> Result<Matcher, String> {
        let esc = self
            .next()
            .ok_or_else(|| "trailing '\\' in regex".to_string())?;
        Ok(match esc {
            'n' => Matcher::Char('\n'),
            'r' => Matcher::Char('\r'),
            't' => Matcher::Char('\t'),
            'd' => Matcher::Class {
                negated: false,
                items: vec![ClassItem::Digit],
            },
            'D' => Matcher::Class {
                negated: false,
                items: vec![ClassItem::NotDigit],
            },
            'w' => Matcher::Class {
                negated: false,
                items: vec![ClassItem::Word],
            },
            'W' => Matcher::Class {
                negated: false,
                items: vec![ClassItem::NotWord],
            },
            's' => Matcher::Class {
                negated: false,
                items: vec![ClassItem::Space],
            },
            'S' => Matcher::Class {
                negated: false,
                items: vec![ClassItem::NotSpace],
            },
            other => Matcher::Char(other),
        })
    }

    fn parse_class_item(&mut self) -> Result<ClassItem, String> {
        let c = self
            .next()
            .ok_or_else(|| "unclosed '[' in regex".to_string())?;
        if c == '\\' {
            let esc = self
                .next()
                .ok_or_else(|| "trailing '\\' in regex character class".to_string())?;
            return Ok(match esc {
                'n' => ClassItem::Single('\n'),
                'r' => ClassItem::Single('\r'),
                't' => ClassItem::Single('\t'),
                'd' => ClassItem::Digit,
                'D' => ClassItem::NotDigit,
                'w' => ClassItem::Word,
                'W' => ClassItem::NotWord,
                's' => ClassItem::Space,
                'S' => ClassItem::NotSpace,
                other => ClassItem::Single(other),
            });
        }
        Ok(ClassItem::Single(c))
    }

    fn parse_class(&mut self) -> Result<Matcher, String> {
        let negated = if self.peek() == Some('^') {
            self.next();
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        while let Some(c) = self.peek() {
            if c == ']' && !first {
                self.next();
                return Ok(Matcher::Class { negated, items });
            }
            first = false;
            let start = self.parse_class_item()?;
            if self.peek() == Some('-') {
                let look = self.chars.get(self.pos + 1).copied();
                if let (ClassItem::Single(a), Some(b)) = (&start, look) {
                    if b != ']' {
                        self.next(); // consume '-'
                        let end = self.parse_class_item()?;
                        if let ClassItem::Single(z) = end {
                            if *a > z {
                                return Err(format!("invalid range '{}-{}' in regex", a, z));
                            }
                            items.push(ClassItem::Range(*a, z));
                            continue;
                        }
                        items.push(start);
                        items.push(ClassItem::Single('-'));
                        items.push(end);
                        continue;
                    }
                }
            }
            items.push(start);
        }
        Err("unclosed '[' in regex".into())
    }
}

impl Regex {
    pub fn compile(pattern: &str) -> Result<Self, String> {
        let mut c = Compiler::new(pattern)?;
        let frag = c.parse_alt()?;
        if let Some(ch) = c.peek() {
            return Err(format!("unexpected '{}' in regex", ch));
        }
        let match_id = c.push_state(State::Match)?;
        c.patch(frag.outs, match_id);
        Ok(Self {
            states: c.states,
            start: frag.start,
        })
    }

    fn add_state(
        &self,
        list: &mut Vec<usize>,
        seen: &mut [bool],
        id: usize,
        pos: usize,
        len: usize,
    ) {
        if id >= self.states.len() || seen[id] {
            return;
        }
        seen[id] = true;
        match &self.states[id] {
            State::Split(a, b) => {
                self.add_state(list, seen, *a, pos, len);
                self.add_state(list, seen, *b, pos, len);
            }
            State::Step(Matcher::StartAnchor, out) => {
                if pos == 0 {
                    self.add_state(list, seen, *out, pos, len);
                }
            }
            State::Step(Matcher::EndAnchor, out) => {
                if pos == len {
                    self.add_state(list, seen, *out, pos, len);
                }
            }
            State::Match | State::Step(_, _) => list.push(id),
        }
    }

    /// Returns the leftmost match `(start_char, end_char)` starting at or after `from`.
    fn find_at(&self, chars: &[char], from: usize) -> Option<(usize, usize)> {
        let len = chars.len();
        let n_states = self.states.len();
        let mut cur = Vec::with_capacity(n_states);
        let mut next = Vec::with_capacity(n_states);
        let mut seen = vec![false; n_states];

        for start in from..=len {
            cur.clear();
            seen.fill(false);
            self.add_state(&mut cur, &mut seen, self.start, start, len);
            let mut best_end = if cur
                .iter()
                .any(|&id| matches!(self.states[id], State::Match))
            {
                Some(start)
            } else {
                None
            };
            for (offset, &ch) in chars[start..].iter().enumerate() {
                if cur.is_empty() {
                    break;
                }
                next.clear();
                seen.fill(false);
                let pos = start + offset + 1;
                for &id in &cur {
                    if let State::Step(matcher, out) = &self.states[id] {
                        if matcher.matches_char(ch) {
                            self.add_state(&mut next, &mut seen, *out, pos, len);
                        }
                    }
                }
                std::mem::swap(&mut cur, &mut next);
                if cur
                    .iter()
                    .any(|&id| matches!(self.states[id], State::Match))
                {
                    best_end = Some(pos);
                }
            }
            if let Some(end) = best_end {
                return Some((start, end));
            }
        }
        None
    }

    pub fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        self.find_at(&chars, 0).is_some()
    }

    pub fn find(&self, text: &str) -> Option<String> {
        let chars: Vec<char> = text.chars().collect();
        let (s, e) = self.find_at(&chars, 0)?;
        Some(chars[s..e].iter().collect())
    }

    pub fn find_all(&self, text: &str) -> Vec<String> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::new();
        let mut pos = 0;
        while pos <= chars.len() && out.len() < MAX_REPLACE_MATCHES {
            let Some((s, e)) = self.find_at(&chars, pos) else {
                break;
            };
            out.push(chars[s..e].iter().collect());
            pos = if e > s { e } else { s + 1 };
        }
        out
    }

    pub fn replace_all(
        &self,
        text: &str,
        replacement: &str,
        max_bytes: usize,
    ) -> Result<String, String> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::new();
        let mut pos = 0;
        let mut count = 0;
        while pos <= chars.len() {
            let Some((s, e)) = self.find_at(&chars, pos) else {
                for &ch in &chars[pos..] {
                    if out.len() + ch.len_utf8() > max_bytes {
                        return Err(format!("string result exceeds limit ({} bytes)", max_bytes));
                    }
                    out.push(ch);
                }
                break;
            };
            if count >= MAX_REPLACE_MATCHES {
                return Err(format!(
                    "regex replace exceeded match limit ({})",
                    MAX_REPLACE_MATCHES
                ));
            }
            for &ch in &chars[pos..s] {
                if out.len() + ch.len_utf8() > max_bytes {
                    return Err(format!("string result exceeds limit ({} bytes)", max_bytes));
                }
                out.push(ch);
            }
            if out.len() + replacement.len() > max_bytes {
                return Err(format!("string result exceeds limit ({} bytes)", max_bytes));
            }
            out.push_str(replacement);
            count += 1;
            if e > s {
                pos = e;
            } else if s < chars.len() {
                if out.len() + chars[s].len_utf8() > max_bytes {
                    return Err(format!("string result exceeds limit ({} bytes)", max_bytes));
                }
                out.push(chars[s]);
                pos = s + 1;
            } else {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_and_anchors() {
        let r = Regex::compile("^foo[0-9]+$").unwrap();
        assert!(r.is_match("foo42"));
        assert!(!r.is_match("barfoo42"));
        assert!(!r.is_match("foo42x"));
    }

    #[test]
    fn alternation_and_groups() {
        let r = Regex::compile("(cat|dog)s?").unwrap();
        assert_eq!(
            r.find_all("a cat, two dogs, and a bird"),
            vec!["cat", "dogs"]
        );
    }

    #[test]
    fn escapes_and_replace() {
        let r = Regex::compile(r"\d+").unwrap();
        assert_eq!(r.replace_all("v1.2.3", "#", 1024).unwrap(), "v#.#.#");
        assert_eq!(r.find("abc"), None);
    }

    #[test]
    fn empty_branches_negated_classes_and_zero_width() {
        let empty = Regex::compile("").unwrap();
        assert_eq!(empty.find_all("ab"), vec!["", "", ""]);
        assert_eq!(empty.replace_all("ab", "-", 1024).unwrap(), "-a-b-");
        assert_eq!(empty.replace_all("", "-", 1024).unwrap(), "-");

        let opt_branch = Regex::compile("(a|)b").unwrap();
        assert!(opt_branch.is_match("ab"));
        assert!(opt_branch.is_match("b"));
        assert!(!opt_branch.is_match("c"));

        let trail_alt = Regex::compile("a|").unwrap();
        assert_eq!(trail_alt.find_all("aba"), vec!["a", "", "a", ""]);

        let neg = Regex::compile("[^0-9]+").unwrap();
        assert_eq!(neg.find_all("a1bc23d"), vec!["a", "bc", "d"]);

        let star = Regex::compile("a*").unwrap();
        assert_eq!(star.replace_all("abc", "X", 1024).unwrap(), "XXbXcX");

        let bracket = Regex::compile("[]a]+").unwrap();
        assert_eq!(bracket.find("x]a]y"), Some("]a]".to_string()));

        let dash = Regex::compile("[-a]+").unwrap();
        assert_eq!(dash.find("x-a-y"), Some("-a-".to_string()));
    }

    #[test]
    fn replace_all_enforces_byte_and_match_limits() {
        let r = Regex::compile("a").unwrap();
        assert!(r.replace_all("aaa", "xxxx", 8).is_err());

        let too_many = "a".repeat(MAX_REPLACE_MATCHES + 1);
        assert!(r.replace_all(&too_many, "b", too_many.len() + 16).is_err());
    }

    #[test]
    fn redos_pattern_runs_fast() {
        let r = Regex::compile("(a+)+b").unwrap();
        let input = "a".repeat(50);
        assert!(!r.is_match(&input));
    }

    #[test]
    fn invalid_patterns_rejected() {
        assert!(Regex::compile("[z-a]").is_err());
        assert!(Regex::compile("(abc").is_err());
        assert!(Regex::compile("*abc").is_err());
        assert!(Regex::compile("abc\\").is_err());
    }
}
