//! AC3-X command-line interface.
//!
//! ```text
//! ac3 encrypt "message" [--mode classic|siv|session|passphrase] [--env PATH]
//! ac3 encrypt "message" --mode passphrase --passphrase-file PATH
//! ac3 decrypt "AC3P...." --passphrase-file PATH
//! ac3 decrypt "AC3X...." [--env PATH]
//! ac3 encrypt-file input [output] [--mode fips|classic] [--chunk-size N]
//! ac3 decrypt-file input [output]
//! ac3 migrate input output [--to-mode fips|classic] [--chunk-size N]
//! ac3 keygen [--show] [--rotate] [--env PATH]
//! ```
//!
//! Reading `-` as the input makes encrypt/decrypt pipe-friendly.

use std::io::Read;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use ac3::keys::{default_env_path, MASTER_KEY_ENV};
use ac3::{Ac3Error, CMainController, KeyManager, Mode, PassphraseCipher, Result};

#[derive(Parser)]
#[command(
    name = "ac3",
    about = "AC3-X educational encryption modes, rebuilt from a thesis cipher in Rust"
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
        /// classic = AC3X; siv = nonce-misuse-resistant; session = X25519 recipient-keyed; passphrase = Argon2id + AES-GCM
        #[arg(long, value_parser = ["classic", "siv", "session", "passphrase"], default_value = "classic")]
        mode: String,
        /// Path to the .env holding AC3_MASTER_KEY (default: project .env)
        #[arg(long)]
        env: Option<PathBuf>,
        /// File containing the passphrase (required for --mode passphrase)
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Decrypt a ciphertext (auto-detects the mode)
    Decrypt {
        /// AC3X... token, or '-' to read stdin
        message: String,
        /// Path to the .env holding AC3_MASTER_KEY
        #[arg(long)]
        env: Option<PathBuf>,
        /// File containing the passphrase (required for AC3P ciphertext)
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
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
    /// Re-encrypt a stream file to a new output without modifying the source
    Migrate {
        input: PathBuf,
        output: PathBuf,
        /// Target stream mode
        #[arg(long, value_parser = ["fips", "classic"], default_value = "fips")]
        to_mode: String,
        /// stream chunk size in bytes
        #[arg(long, default_value_t = ac3::DEFAULT_CHUNK_SIZE)]
        chunk_size: usize,
        /// Path to the .env holding active and archived AC3_MASTER_KEY values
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

fn read_passphrase_file(path: Option<&Path>) -> Result<Zeroizing<Vec<u8>>> {
    let path = path.ok_or_else(|| {
        Ac3Error::InvalidArgument("Passphrase mode requires --passphrase-file.".into())
    })?;
    let mut passphrase = Zeroizing::new(std::fs::read(path)?);
    if passphrase.last() == Some(&b'\n') {
        passphrase.pop();
        if passphrase.last() == Some(&b'\r') {
            passphrase.pop();
        }
    }
    if passphrase.is_empty() {
        return Err(Ac3Error::InvalidArgument(
            "Passphrase file must contain a non-empty passphrase.".into(),
        ));
    }
    Ok(passphrase)
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Encrypt {
            message,
            mode,
            env,
            passphrase_file,
        } => {
            let plaintext = read_input(&message)?;
            if mode == "passphrase" {
                if env.is_some() {
                    return Err(Ac3Error::InvalidArgument(
                        "--env does not apply to passphrase mode.".into(),
                    ));
                }
                let passphrase = read_passphrase_file(passphrase_file.as_deref())?;
                println!("{}", PassphraseCipher::encrypt(&passphrase, &plaintext)?);
            } else {
                if passphrase_file.is_some() {
                    return Err(Ac3Error::InvalidArgument(
                        "--passphrase-file is only valid with --mode passphrase.".into(),
                    ));
                }
                let controller = build_controller(&env)?;
                let token = controller.encrypt(&plaintext, Mode::parse(&mode)?)?;
                println!("{token}");
            }
        }
        Command::Decrypt {
            message,
            env,
            passphrase_file,
        } => {
            let token = read_input(&message)?;
            if token.starts_with(ac3::PASSPHRASE_PREFIX) {
                if env.is_some() {
                    return Err(Ac3Error::InvalidArgument(
                        "--env does not apply to passphrase ciphertext.".into(),
                    ));
                }
                let passphrase = read_passphrase_file(passphrase_file.as_deref())?;
                println!("{}", PassphraseCipher::decrypt(&passphrase, &token)?);
            } else {
                if passphrase_file.is_some() {
                    return Err(Ac3Error::InvalidArgument(
                        "--passphrase-file is only valid for AC3P ciphertext.".into(),
                    ));
                }
                let controller = build_controller(&env)?;
                println!("{}", controller.decrypt(&token)?);
            }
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
        Command::Migrate {
            input,
            output,
            to_mode,
            chunk_size,
            env,
        } => {
            let controller = build_controller(&env)?;
            let out = controller.migrate_file(
                &input,
                &output,
                Mode::parse(&to_mode)?,
                Some(chunk_size),
            )?;
            println!(
                "Migrated ({to_mode}): {} -> {}",
                input.display(),
                out.display()
            );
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
