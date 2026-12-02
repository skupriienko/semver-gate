#![forbid(unsafe_code)]

use std::env;
use std::io::{self, BufRead, Read, Write};

use semver_gate_rs::{scan_source, to_json};

fn unescape_json_string(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') || !trimmed.ends_with('"') || trimmed.len() < 2 {
        return Err("expected_json_string");
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    match chars.next() {
                        Some(h) => hex.push(h),
                        None => return Err("truncated_unicode_escape"),
                    }
                }
                let code = u32::from_str_radix(&hex, 16).map_err(|_| "invalid_unicode_escape")?;
                let decoded = char::from_u32(code).ok_or("invalid_unicode_scalar")?;
                out.push(decoded);
            }
            _ => return Err("invalid_escape"),
        }
    }
    Ok(out)
}

fn run_worker() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_lock = stdout.lock();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let payload = match unescape_json_string(&line) {
            Ok(s) => s,
            Err(err) => {
                let _ = writeln!(out_lock, "{{\"error\":\"{err}\"}}");
                let _ = out_lock.flush();
                continue;
            }
        };
        let telemetry = scan_source(&payload);
        let _ = writeln!(out_lock, "{}", to_json(&telemetry));
        let _ = out_lock.flush();
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("semver-gate-rs {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--worker") {
        run_worker();
        return;
    }

    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_err() {
        eprintln!("{{\"error\":\"invalid_utf8_stdin\"}}");
        std::process::exit(1);
    }
    let telemetry = scan_source(&buf);
    println!("{}", to_json(&telemetry));
}

#[cfg(test)]
mod tests {
    use super::unescape_json_string;

    #[test]
    fn decodes_json_string_escapes() {
        let raw = r#""def f():\n\treturn \"ok\"\\""#;
        let decoded = unescape_json_string(raw).expect("valid json string");
        assert_eq!(decoded, "def f():\n\treturn \"ok\"\\");
    }
}
