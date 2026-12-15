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

use std::io::{self, ErrorKind};

use batonlabs_turn_server::{RestHooks, default_threads, options, run};

fn main() {
    // Errors as plain text, not Rust's debug form.
    if let Err(err) = start() {
        eprintln!("turn-server: {err}");
        std::process::exit(1);
    }
}

/// Starts the server; returns only if starting fails.
fn start() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = options::parse(
        &args,
        std::env::var("TURN_SECRET").ok(),
        |path| std::fs::read_to_string(path),
        default_threads(),
    )?;
    let Some(secret) = &options.secret else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "set TURN_SECRET to the TURN REST shared secret (or static-auth-secret in the file)",
        ));
    };
    let hooks = RestHooks::new(secret);
    run(options, hooks)
}
