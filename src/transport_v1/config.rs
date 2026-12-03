use super::valid_identity;
use base64::{engine::general_purpose::STANDARD, Engine};
use hbb_common::{
    anyhow::{anyhow, ensure, Context},
    sodiumoxide::crypto::sign,
    ResultType,
};
use rustls::pki_types::DnsName;
use serde::{
    de::{self, Deserialize, DeserializeOwned, MapAccess, Visitor},
    Deserializer,
};
use serde_derive::Deserialize;
use std::{
    collections::{hash_map::Entry, HashMap},
    env, fmt,
    fs::File,
    io::Read,
    marker::PhantomData,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;

pub struct HbbsConfig {
    pub listen: SocketAddr,
    pub authority_id: String,
    pub tls_cert_chain_pem: PathBuf,
    pub tls_private_key_pem: PathBuf,
    pub host_keys: HashMap<String, sign::PublicKey>,
    pub relay: RelayEndpoint,
}

pub struct RelayEndpoint {
    pub authority_id: String,
    pub tls_name: String,
    pub address: SocketAddr,
}

pub struct HbbrConfig {
    pub listen: SocketAddr,
    pub authority_id: String,
    pub tls_cert_chain_pem: PathBuf,
    pub tls_private_key_pem: PathBuf,
    pub issuer_id: String,
    pub issuer_public_key: sign::PublicKey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HbbsJson {
    listen: SocketAddr,
    authority_id: String,
    tls_cert_chain_pem: PathBuf,
    tls_private_key_pem: PathBuf,
    #[serde(deserialize_with = "enrolled_keys")]
    host_keys: HashMap<String, sign::PublicKey>,
    #[serde(deserialize_with = "config_object")]
    relay: RelayJson,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayJson {
    authority_id: String,
    tls_name: String,
    address: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HbbrJson {
    listen: SocketAddr,
    authority_id: String,
    tls_cert_chain_pem: PathBuf,
    tls_private_key_pem: PathBuf,
    issuer_id: String,
    issuer_public_key: String,
}

impl HbbsConfig {
    pub fn load_from_env() -> ResultType<Option<Self>> {
        load_from_env("HBBS_TRANSPORT_V1_CONFIG", Self::load)
    }

    fn load(path: &Path) -> ResultType<Self> {
        let raw: HbbsJson = read_json(path)?;
        ensure!(valid_identity(&raw.authority_id), "Invalid authority_id");
        ensure!(
            valid_identity(&raw.relay.authority_id),
            "Invalid relay.authority_id"
        );
        ensure!(
            !raw.relay.tls_name.contains('_')
                && DnsName::try_from(raw.relay.tls_name.as_str()).is_ok(),
            "Invalid relay.tls_name"
        );
        let address = raw.relay.address;
        let ip = address.ip().to_canonical();
        ensure!(
            address.port() != 0
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != Ipv4Addr::BROADCAST,
            "Invalid relay.address"
        );
        Ok(Self {
            listen: raw.listen,
            authority_id: raw.authority_id,
            tls_cert_chain_pem: resolve_pem(path, &raw.tls_cert_chain_pem)
                .context("Invalid tls_cert_chain_pem")?,
            tls_private_key_pem: resolve_pem(path, &raw.tls_private_key_pem)
                .context("Invalid tls_private_key_pem")?,
            host_keys: raw.host_keys,
            relay: RelayEndpoint {
                authority_id: raw.relay.authority_id,
                tls_name: raw.relay.tls_name,
                address,
            },
        })
    }
}

impl HbbrConfig {
    pub fn load_from_env() -> ResultType<Option<Self>> {
        load_from_env("HBBR_TRANSPORT_V1_CONFIG", Self::load)
    }

    fn load(path: &Path) -> ResultType<Self> {
        let raw: HbbrJson = read_json(path)?;
        ensure!(valid_identity(&raw.authority_id), "Invalid authority_id");
        ensure!(valid_identity(&raw.issuer_id), "Invalid issuer_id");
        Ok(Self {
            listen: raw.listen,
            authority_id: raw.authority_id,
            tls_cert_chain_pem: resolve_pem(path, &raw.tls_cert_chain_pem)
                .context("Invalid tls_cert_chain_pem")?,
            tls_private_key_pem: resolve_pem(path, &raw.tls_private_key_pem)
                .context("Invalid tls_private_key_pem")?,
            issuer_id: raw.issuer_id,
            issuer_public_key: decode_public_key(&raw.issuer_public_key)
                .context("Invalid issuer_public_key")?,
        })
    }
}

fn load_from_env<T>(
    env_key: &str,
    load: impl FnOnce(&Path) -> ResultType<T>,
) -> ResultType<Option<T>> {
    let Some(path) = env::var_os(env_key) else {
        return Ok(None);
    };
    load(Path::new(&path))
        .with_context(|| format!("Invalid {env_key} profile"))
        .map(Some)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> ResultType<T> {
    let mut bytes = Vec::new();
    File::open(path)
        .context("Could not open transport configuration")?
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .context("Could not read transport configuration")?;
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "Transport configuration exceeds 1 MiB"
    );
    let mut parser = serde_json::Deserializer::from_slice(&bytes);
    let profile = config_object(&mut parser).and_then(|profile| {
        parser.end()?;
        Ok(profile)
    });
    profile.map_err(|error| {
        anyhow!(
            "Invalid transport configuration at line {}, column {}",
            error.line(),
            error.column()
        )
    })
}

fn config_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a configuration object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(PhantomData))
}

fn resolve_pem(config_path: &Path, pem: &Path) -> ResultType<PathBuf> {
    ensure!(
        !pem.as_os_str().is_empty() && !pem.as_os_str().as_encoded_bytes().contains(&0),
        "Invalid PEM file path"
    );
    #[cfg(windows)]
    ensure!(
        pem.is_absolute()
            || (!pem.has_root()
                && !matches!(
                    pem.components().next(),
                    Some(std::path::Component::Prefix(_))
                )),
        "PEM path must be absolute or relative to the configuration directory"
    );
    let directory = config_path.parent().unwrap_or(Path::new("."));
    Ok(directory.join(pem))
}

fn decode_public_key(value: &str) -> ResultType<sign::PublicKey> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| anyhow!("Expected a standard padded base64 Ed25519 public key"))?;
    let key = sign::PublicKey::from_slice(&bytes).context("Invalid Ed25519 public key length")?;
    ensure!(
        STANDARD.encode(&bytes) == value,
        "Noncanonical Ed25519 public key encoding"
    );
    Ok(key)
}

fn enrolled_keys<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, sign::PublicKey>, D::Error> {
    struct EnrolledKeys;

    impl<'de> Visitor<'de> for EnrolledKeys {
        type Value = HashMap<String, sign::PublicKey>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an object mapping exact host IDs to public keys")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut keys = HashMap::new();
            while let Some((id, value)) = map.next_entry::<String, String>()? {
                if !valid_identity(&id) {
                    return Err(de::Error::custom("Invalid enrolled host ID"));
                }
                match keys.entry(id) {
                    Entry::Vacant(entry) => {
                        entry.insert(decode_public_key(&value).map_err(de::Error::custom)?);
                    }
                    Entry::Occupied(_) => {
                        return Err(de::Error::custom("Duplicate enrolled host ID"));
                    }
                }
            }
            Ok(keys)
        }
    }

    deserializer.deserialize_map(EnrolledKeys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reads_profiles_and_rejects_ambiguous_or_invalid_configurations() {
        hbb_common::sodiumoxide::init().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("v1.json");
        let (pk, _) = sign::keypair_from_seed(&sign::Seed([7; sign::SEEDBYTES]));
        let key = STANDARD.encode(pk.as_ref());
        let hbbs = format!(
            r#"{{
                "listen":"127.0.0.1:0", "authority_id":"issuer",
                "tls_cert_chain_pem":"cert.pem", "tls_private_key_pem":"key.pem",
                "host_keys":{{"100":"{key}"}},
                "relay":{{"authority_id":"relay","tls_name":"relay.example","address":"[::1]:443"}}
            }}"#
        );
        fs::write(&path, &hbbs).unwrap();
        let config = HbbsConfig::load(&path).unwrap();
        assert_eq!(config.host_keys["100"], pk);
        assert_eq!(config.relay.address, "[::1]:443".parse().unwrap());
        assert_eq!(config.relay.tls_name, "relay.example");
        assert_eq!(config.tls_private_key_pem, folder.path().join("key.pem"));

        let invalid_hbbs = [
            format!(
                r#"["127.0.0.1:0","issuer","cert.pem","key.pem",{{"100":"{key}"}},{{"authority_id":"relay","tls_name":"relay.example","address":"[::1]:443"}}]"#
            ),
            hbbs.replace(
                r#"{"authority_id":"relay","tls_name":"relay.example","address":"[::1]:443"}"#,
                r#"["relay","relay.example","[::1]:443"]"#,
            ),
            hbbs.replace(r#""host_keys":"#, r#""extra":1,"host_keys":"#),
            hbbs.replace(r#""listen":"#, r#""listen":"127.0.0.1:1","listen":"#),
            hbbs.replace(r#""100":"#, &format!(r#""100":"{key}","\u003100":"#)),
            hbbs.replace(r#""100":"#, r#"""":"#),
            hbbs.replace("relay.example", "relay.example:443"),
            hbbs.replace("relay.example", "127.0.0.1"),
            hbbs.replace("[::1]:443", "[::1]:0"),
            hbbs.replace("[::1]:443", "0.0.0.0:443"),
            hbbs.replace("[::1]:443", "[::ffff:224.0.0.1]:443"),
            hbbs.replace(&key, key.trim_end_matches('=')),
            format!("{hbbs} trailing"),
        ];
        for (case, json) in invalid_hbbs.into_iter().enumerate() {
            fs::write(&path, json).unwrap();
            assert!(HbbsConfig::load(&path).is_err(), "hbbs case {case}");
        }

        let hbbr = format!(
            r#"{{
                "listen":"[::]:443", "authority_id":"relay",
                "tls_cert_chain_pem":"cert.pem", "tls_private_key_pem":"key.pem",
                "issuer_id":"issuer", "issuer_public_key":"{key}"
            }}"#
        );
        fs::write(&path, &hbbr).unwrap();
        assert_eq!(HbbrConfig::load(&path).unwrap().issuer_public_key, pk);
        fs::write(
            &path,
            format!(r#"["[::]:443","relay","cert.pem","key.pem","issuer","{key}"]"#),
        )
        .unwrap();
        assert!(HbbrConfig::load(&path).is_err());
        #[cfg(windows)]
        for ambiguous in [r"\rooted.pem", "C:drive-relative.pem"] {
            let json_path = serde_json::to_string(ambiguous).unwrap();
            fs::write(&path, hbbr.replace(r#""key.pem""#, &json_path)).unwrap();
            assert!(HbbrConfig::load(&path).is_err());
        }
        fs::write(&path, hbbr.replace("key.pem", "")).unwrap();
        assert!(HbbrConfig::load(&path).is_err());
        fs::write(&path, hbbr.replace(&key, "AA==")).unwrap();
        assert!(HbbrConfig::load(&path).is_err());
        fs::write(&path, format!("{hbbr}{}", " ".repeat(MAX_CONFIG_BYTES))).unwrap();
        assert!(HbbrConfig::load(&path).is_err());
    }
}
