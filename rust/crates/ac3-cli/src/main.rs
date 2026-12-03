//! AC3-X command-line interface.
//!
//! ```text
//! ac3 encrypt "message" [--mode classic|siv|session] [--env PATH]
//! ac3 decrypt "AC3X...." [--env PATH]
//! ac3 encrypt-file input [output] [--mode fips|classic] [--chunk-size N]
//! ac3 decrypt-file input [output]
//! ac3 keygen [--show] [--rotate] [--env PATH]
//! ```
//!
//! Reading `-` as the input makes encrypt/decrypt pipe-friendly.

use std::io::Read;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use ac3::keys::{default_env_path, MASTER_KEY_ENV};
use ac3::{CMainController, KeyManager, Mode, Result};

#[derive(Parser)]
#[command(
    name = "ac3",
    about = "AC3-X — five-layer thesis pipeline + FIPS-grade AES-256-GCM"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a text message
    Encrypt {
        /// Plaintext, or '-' to read stdin
        message: String,
        /// classic = AC3X five-layer (default); siv = nonce-misuse-resistant; session = X25519 recipient-keyed
        #[arg(long, value_parser = ["classic", "siv", "session"], default_value = "classic")]
        mode: String,
        /// Path to the .env holding AC3_MASTER_KEY (default: project .env)
        #[arg(long)]
        env: Option<PathBuf>,
    },
    /// Decrypt a ciphertext (auto-detects the mode)
    Decrypt {
        /// AC3X... token, or '-' to read stdin
        message: String,
        /// Path to the .env holding AC3_MASTER_KEY
        #[arg(long)]
        env: Option<PathBuf>,
    },
    /// Encrypt a file
    EncryptFile {
        input: PathBuf,
        /// default: <input>.ac3
        output: Option<PathBuf>,
        /// fips = AES-256-GCM (default); classic = five-layer thesis scheme
        #[arg(long, value_parser = ["fips", "classic"], default_value = "fips")]
        mode: String,
        /// stream chunk size in bytes
        #[arg(long, default_value_t = ac3::DEFAULT_CHUNK_SIZE)]
        chunk_size: usize,
        /// Path to the .env holding AC3_MASTER_KEY
        #[arg(long)]
        env: Option<PathBuf>,
    },
    /// Decrypt a .ac3 file
    DecryptFile {
        input: PathBuf,
        /// default: <input> minus .ac3
        output: Option<PathBuf>,
        /// Path to the .env holding AC3_MASTER_KEY
        #[arg(long)]
        env: Option<PathBuf>,
    },
    /// Create the master key if missing
    Keygen {
        /// print the full key (sensitive!)
        #[arg(long)]
        show: bool,
        /// retire the active key into the archive and generate a fresh one
        #[arg(long)]
        rotate: bool,
        /// Path to the .env holding AC3_MASTER_KEY
        #[arg(long)]
        env: Option<PathBuf>,
    },
}

fn build_controller(env: &Option<PathBuf>) -> Result<CMainController> {
    match env {
        Some(path) => CMainController::new(path),
        None => CMainController::new_default(),
    }
}

fn read_input(value: &str) -> Result<String> {
    if value == "-" {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)?;
        Ok(text.trim_end_matches(['\r', '\n']).to_string())
    } else {
        Ok(value.to_string())
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Encrypt { message, mode, env } => {
            let controller = build_controller(&env)?;
            let token = controller.encrypt(&read_input(&message)?, Mode::parse(&mode)?)?;
            println!("{token}");
        }
        Command::Decrypt { message, env } => {
            let controller = build_controller(&env)?;
            println!("{}", controller.decrypt(&read_input(&message)?)?);
        }
        Command::EncryptFile {
            input,
            output,
            mode,
            chunk_size,
            env,
        } => {
            let controller = build_controller(&env)?;
            let out = controller.encrypt_file(
                &input,
                output.as_deref(),
                Mode::parse(&mode)?,
                Some(chunk_size),
            )?;
            println!(
                "Encrypted ({mode}): {} -> {}",
                input.display(),
                out.display()
            );
        }
        Command::DecryptFile { input, output, env } => {
            let controller = build_controller(&env)?;
            let out = controller.decrypt_file(&input, output.as_deref())?;
            println!("Decrypted: {} -> {}", input.display(), out.display());
        }
        Command::Keygen { show, rotate, env } => {
            let env_file = env.unwrap_or_else(default_env_path);
            let existed_before = std::fs::read_to_string(&env_file)
                .map(|text| {
                    text.lines()
                        .any(|line| line.trim().starts_with(&format!("{MASTER_KEY_ENV}=")))
                })
                .unwrap_or(false);
            let manager = KeyManager::new(&env_file)?;
            if rotate {
                let result = manager.rotate()?;
                println!("Rotated: active key archived as {}", result.archived_as);
                println!(
                    "  old key id: {}  (archived data stays decryptable)",
                    hex::encode(result.old_key_id)
                );
                println!("  new key id: {}", hex::encode(result.new_key_id));
            } else {
                let state = if existed_before {
                    "already existed"
                } else {
                    "created"
                };
                if show {
                    println!("Key (hex): {}", hex::encode(&manager.master_key()[..]));
                }
                println!(
                    "Master key: {state} ({MASTER_KEY_ENV} in {})",
                    env_file.display()
                );
            }
        }
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
