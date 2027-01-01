use ward::{fmt, json, lexer, parser};

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        // SplitMix64 deterministic PRNG (zero external crates).
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
}

#[test]
fn lexer_and_parser_never_panic_on_arbitrary_ascii_and_utf8() {
    let alphabet: &[char] = &[
        'a', 'z', '0', '9', '_', ' ', '\t', '\n', '{', '}', '(', ')', '[', ']', '"', '\'', '\\',
        '/', '+', '-', '*', '=', '!', '<', '>', '&', '|', '?', '.', ',', ':', ';', 'é', '中',
    ];
    let mut rng = Rng(0x5eed_cafe_1234_5678);
    for _ in 0..500 {
        let len = (rng.next_u64() % 64) as usize;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = (rng.next_u64() as usize) % alphabet.len();
            s.push(alphabet[idx]);
        }
        if let Ok(tokens) = lexer::tokenize(&s) {
            let _ = parser::parse(tokens);
        }
        let _ = fmt::format_source(&s);
    }
}

#[test]
fn json_parser_never_panics_on_mutated_inputs() {
    let alphabet: &[char] = &[
        '{', '}', '[', ']', '"', ':', ',', '\\', 'u', '0', '1', '9', 'a', 'f', '-', '+', 'e', '.',
        't', 'r', 'u', 'l', 's', 'n', ' ', '\n', '中',
    ];
    let mut rng = Rng(0xdead_beef_cafe_babe);
    for _ in 0..500 {
        let len = (rng.next_u64() % 48) as usize;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = (rng.next_u64() as usize) % alphabet.len();
            s.push(alphabet[idx]);
        }
        let _ = json::parse(&s);
    }
}

#[test]
fn formatter_roundtrip_is_idempotent_on_valid_programs() {
    let samples = [
        "print(1 + 2)\n",
        "let x = 10\nif x > 5 {\nprint(\"big\")\n} else {\nprint(\"small\")\n}\n",
        "fn sq(n) {\nreturn n * n\n}\nprint(sq(4))\n",
        "for i in range(0, 3) {\nprint(i)\n}\n",
    ];
    for s in samples {
        let f1 = fmt::format_source(s).unwrap();
        let f2 = fmt::format_source(&f1).unwrap();
        assert_eq!(f1, f2, "formatter not idempotent for:\n{s}");
    }
}
