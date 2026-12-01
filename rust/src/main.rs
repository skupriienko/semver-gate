#![forbid(unsafe_code)]

use std::io::{self, Read};

use semver_gate_rs::{scan_source, to_json};

fn main() {
    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_err() {
        eprintln!("{{\"error\":\"invalid_utf8_stdin\"}}");
        std::process::exit(1);
    }
    let telemetry = scan_source(&buf);
    println!("{}", to_json(&telemetry));
}
