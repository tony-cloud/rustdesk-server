//! Offline Ed25519 signing utility for rustdesk-server self-update manifests.
//!
//! Never shipped in server release archives or containers.

use base64::prelude::{Engine as _, BASE64_STANDARD};
use clap::{Parser, Subcommand};
use sodiumoxide::crypto::sign;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process,
};

const UPDATE_SIGNING_DOMAIN: &[u8] = b"rustdesk-server/update/v1\n";

#[derive(Parser)]
#[command(
    name = "server-sign",
    about = "Offline Ed25519 signer for rustdesk-server self-update manifests"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new Ed25519 signing seed file (0600, refuses to overwrite) and print its public key.
    GenKey {
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a manifest file and write the base64 Ed25519 signature.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify a manifest file against a base64 Ed25519 public key and signature file.
    Verify {
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
    /// Print the base64 public key corresponding to an Ed25519 seed file.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
}

fn read_seed(path: &Path) -> Result<sign::Seed, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read key file: {e}"))?;
    let bytes = BASE64_STANDARD
        .decode(text.trim())
        .map_err(|_| "invalid base64 key seed".to_string())?;
    sign::Seed::from_slice(&bytes).ok_or_else(|| "key seed must be 32 bytes".to_string())
}

fn write_private_file(path: &Path, content: &[u8], create_new: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create parent dir: {e}"))?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    if create_new {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    file.write_all(content)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync {}: {e}", path.display()))?;
    Ok(())
}

fn signing_message(payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(UPDATE_SIGNING_DOMAIN.len() + payload.len());
    message.extend_from_slice(UPDATE_SIGNING_DOMAIN);
    message.extend_from_slice(payload);
    message
}

fn run(cli: Cli) -> Result<(), String> {
    sodiumoxide::init().map_err(|_| "failed to initialize libsodium".to_string())?;
    match cli.command {
        Command::GenKey { out } => {
            let mut seed_bytes = [0u8; sign::SEEDBYTES];
            sodiumoxide::randombytes::randombytes_into(&mut seed_bytes);
            let seed = sign::Seed(seed_bytes);
            let (pk, _sk) = sign::keypair_from_seed(&seed);
            let encoded_seed = format!("{}\n", BASE64_STANDARD.encode(seed.0));
            write_private_file(&out, encoded_seed.as_bytes(), true)?;
            println!("{}", BASE64_STANDARD.encode(pk.0));
            Ok(())
        }
        Command::Sign { key, input, output } => {
            let seed = read_seed(&key)?;
            let (_pk, sk) = sign::keypair_from_seed(&seed);
            let payload =
                fs::read(&input).map_err(|e| format!("cannot read {}: {e}", input.display()))?;
            let sig = sign::sign_detached(&signing_message(&payload), &sk);
            let encoded = format!("{}\n", BASE64_STANDARD.encode(sig.to_bytes()));
            write_private_file(&output, encoded.as_bytes(), false)?;
            Ok(())
        }
        Command::Verify {
            public_key,
            input,
            signature,
        } => {
            let pk_bytes = BASE64_STANDARD
                .decode(public_key.trim())
                .map_err(|_| "invalid base64 public key".to_string())?;
            let pk = sign::PublicKey::from_slice(&pk_bytes)
                .ok_or_else(|| "public key must be 32 bytes".to_string())?;
            let sig_text = fs::read_to_string(&signature)
                .map_err(|e| format!("cannot read {}: {e}", signature.display()))?;
            let sig_bytes = BASE64_STANDARD
                .decode(sig_text.trim())
                .map_err(|_| "invalid base64 signature".to_string())?;
            let sig = sign::Signature::from_bytes(&sig_bytes)
                .map_err(|_| "signature must be 64 bytes".to_string())?;
            let payload =
                fs::read(&input).map_err(|e| format!("cannot read {}: {e}", input.display()))?;
            if !sign::verify_detached(&sig, &signing_message(&payload), &pk) {
                return Err("signature verification failed".to_string());
            }
            println!("OK");
            Ok(())
        }
        Command::Pubkey { key } => {
            let seed = read_seed(&key)?;
            let (pk, _sk) = sign::keypair_from_seed(&seed);
            println!("{}", BASE64_STANDARD.encode(pk.0));
            Ok(())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("server-sign: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustdesk-server-sign-test-{}-{nanos}",
            process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn gen_sign_verify_round_trip() {
        let dir = temp_dir();
        let key_path = dir.join("update.key");
        let manifest_path = dir.join("manifest.json");
        let sig_path = dir.join("manifest.sig");
        fs::write(&manifest_path, br#"{"version":"v1.1.16-tony.2"}"#).unwrap();

        run(Command::GenKey {
            out: key_path.clone(),
        }
        .into())
        .unwrap();
        assert!(run(Command::GenKey {
            out: key_path.clone(),
        }
        .into())
        .is_err());

        let seed = read_seed(&key_path).unwrap();
        let (pk, _) = sign::keypair_from_seed(&seed);
        let pk_b64 = BASE64_STANDARD.encode(pk.0);

        run(Command::Sign {
            key: key_path,
            input: manifest_path.clone(),
            output: sig_path.clone(),
        }
        .into())
        .unwrap();

        run(Command::Verify {
            public_key: pk_b64.clone(),
            input: manifest_path.clone(),
            signature: sig_path.clone(),
        }
        .into())
        .unwrap();

        fs::write(&manifest_path, br#"{"version":"v1.1.16-tony.3"}"#).unwrap();
        assert!(run(Command::Verify {
            public_key: pk_b64,
            input: manifest_path,
            signature: sig_path,
        }
        .into())
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    impl From<Command> for Cli {
        fn from(command: Command) -> Self {
            Self { command }
        }
    }
}
