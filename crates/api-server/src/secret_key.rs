/// The Rocket `secret_key` (signs the private cookies): `ROCKET_SECRET_KEY` when set,
/// else a random key stored in `secret_key.txt` in the data directory.
pub fn rocket_secret_key() -> String {
    use base64::prelude::{Engine as _, BASE64_STANDARD};
    use rand::RngCore;
    if let Ok(key) = std::env::var("ROCKET_SECRET_KEY") {
        if !key.is_empty() {
            return key;
        }
    }
    use std::io::Write;
    let path = "secret_key.txt";
    let mut bytes = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut bytes);
    let key = BASE64_STANDARD.encode(bytes);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            if let Err(err) = file.write_all(key.as_bytes()) {
                log::error!("cannot persist {path}: {err}");
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(existing) = std::fs::read_to_string(path) {
                let existing = existing.trim();
                if !existing.is_empty() {
                    return existing.to_owned();
                }
            }
            log::error!("cannot read {path}; using a temporary key");
        }
        Err(err) => log::error!("cannot persist {path}: {err}"),
    }
    key
}
