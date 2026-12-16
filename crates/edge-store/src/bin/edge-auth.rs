//! Make entries for the store's `--auth` file: users with Argon2id password
//! hashes and API tokens stored as SHA-256 hashes.
//!
//! ```text
//! edge-auth user alice --role operator        # reads the password from stdin
//! edge-auth token prometheus --role viewer    # prints a new token once
//! ```
//!
//! Each command prints a TOML block to append to the file; the store picks
//! up changes within a few seconds.

use clap::{Parser, Subcommand};
use edge_store::auth::{hash_password, new_token, Role};
use std::io::{BufRead, IsTerminal, Write};

#[derive(Parser)]
#[command(about = "Make users and API tokens for edge-store --auth")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum RoleArg {
    /// Read everything: UI, read API, counterfactual replays, /metrics.
    Viewer,
    /// Also actions with side effects, such as test notifications.
    Operator,
}

impl From<RoleArg> for Role {
    fn from(r: RoleArg) -> Role {
        match r {
            RoleArg::Viewer => Role::Viewer,
            RoleArg::Operator => Role::Operator,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// A user who signs in to the web UI. The password is read from stdin
    /// (one line; at a terminal, typed twice).
    User {
        name: String,
        #[arg(long, value_enum, default_value = "viewer")]
        role: RoleArg,
    },
    /// An API token for scripts and Prometheus (Authorization: Bearer).
    Token {
        name: String,
        #[arg(long, value_enum, default_value = "viewer")]
        role: RoleArg,
    },
}

fn read_line(prompt: &str) -> anyhow::Result<String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("{prompt}");
        std::io::stderr().flush()?;
    }
    let mut s = String::new();
    stdin.lock().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

fn main() -> anyhow::Result<()> {
    match Args::parse().cmd {
        Cmd::User { name, role } => {
            if name.is_empty() || name.contains(['|', ' ', '"']) {
                anyhow::bail!("user names cannot be empty or contain spaces, quotes or '|'");
            }
            let pw = read_line("Password: ")?;
            if std::io::stdin().is_terminal() && read_line("Again: ")? != pw {
                anyhow::bail!("the passwords differ");
            }
            if pw.chars().count() < 10 {
                anyhow::bail!("use at least 10 characters");
            }
            let role: Role = role.into();
            println!("[[user]]\nname = \"{name}\"\nrole = \"{}\"\npassword_hash = \"{}\"", role.as_str(), hash_password(&pw)?);
        }
        Cmd::Token { name, role } => {
            let (token, hash) = new_token()?;
            let role: Role = role.into();
            eprintln!("Token (shown once, give it to the client): {token}");
            println!("[[token]]\nname = \"{}\"\nrole = \"{}\"\nhash = \"{hash}\"", name.replace('"', ""), role.as_str());
        }
    }
    Ok(())
}
