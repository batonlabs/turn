//! `turn-server`: the batonlabs TURN server, with TURN REST credentials.
//!
//! ```text
//! TURN_SECRET=... turn-server [--config FILE] [flags]
//! ```
//!
//! Settings come from a TOML file with coturn's key names, overridden by
//! flags (see `options`).
//!
//! The shared secret is read from the environment, not the command
//! line, where any user on the machine could see it with `ps`.

use batonlabs_turn_server::{default_threads, options, run};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let secret = std::env::var("TURN_SECRET").ok();
    let result = options::parse(
        &args,
        secret,
        |path| std::fs::read_to_string(path),
        default_threads(),
    )
    .and_then(run);
    // Errors as plain text, not Rust's debug form.
    if let Err(err) = result {
        eprintln!("turn-server: {err}");
        std::process::exit(1);
    }
}
