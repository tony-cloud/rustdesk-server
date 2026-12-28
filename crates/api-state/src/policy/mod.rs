mod protocol;
pub mod settings;
mod store;

pub use protocol::{
    BootstrapApproval, ChallengeRequest, DeviceRequest, EnrollmentRequest, HostVerification,
    OwnerConfirmation, PasswordChange, PasswordReveal, PasswordRotation, RecoveryDecision,
    RememberAccount, RememberSelector, Signed, Signer,
};
pub use store::{
    Assignment, GroupChange, RevisionChange, ScopeChange, TemplateAssignment, TemplateChange,
    TicketRequest,
};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::OnceLock};
use uuid::Uuid;

use crate::ApiState;

const CATALOG_BYTES: &[u8] = include_bytes!("../../policy/catalog-v1.json");

#[derive(Serialize)]
pub struct Catalog {
    pub sha256: String,
    pub schema_version: u32,
    pub entries: Vec<CatalogEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct CatalogEntry {
    key: String,
    classification: String,
    modes: Vec<String>,
    platforms: Vec<String>,
    value_type: String,
    allowed_values: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    numeric_range: Option<NumericRange>,
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
struct NumericRange {
    min: i32,
    max: i32,
    scale: u32,
}

impl Catalog {
    fn entry(&self, key: &str) -> Option<&CatalogEntry> {
        self.entries.iter().find(|entry| entry.key == key)
    }
}

impl CatalogEntry {
    fn supported_on(&self, platform: &str) -> bool {
        matches!(self.classification.as_str(), "runtime" | "restrict-only")
            && !self.modes.is_empty()
            && self.platforms.iter().any(|value| value == platform)
    }

    fn allows_value(&self, value: &Value) -> bool {
        if let Some(range) = self
            .numeric_range
            .as_ref()
            .filter(|_| self.value_type == "integer")
        {
            return range.scale == 1
                && value.as_i64().is_some_and(|value| {
                    (i64::from(range.min)..=i64::from(range.max)).contains(&value)
                });
        }
        if self.value_type == "decimal" {
            let Some((range, value)) = self.numeric_range.as_ref().zip(value.as_f64()) else {
                return false;
            };
            let scale = f64::from(range.scale);
            let units = (value * scale).round();
            return value.is_finite()
                && units.is_finite()
                && units >= f64::from(range.min)
                && units <= f64::from(range.max)
                && units / scale == value;
        }
        if self.value_type == "string" && self.allowed_values.is_empty() {
            return value.as_str().is_some_and(|s| {
                s.len() <= 1024 && !s.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
            });
        }
        (match self.value_type.as_str() {
            "bool" | "boolean" => value.is_boolean(),
            "enum" | "string" => value.is_string(),
            "integer" => value.as_i64().is_some(),
            _ => false,
        }) && self.allowed_values.contains(value)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn catalog() -> Result<&'static Catalog, PolicyError> {
    static CATALOG: OnceLock<Result<Catalog, serde_json::Error>> = OnceLock::new();
    #[derive(Deserialize)]
    struct Document {
        schema_version: u32,
        entries: Vec<CatalogEntry>,
    }
    match CATALOG.get_or_init(|| {
        let document: Document = serde_json::from_slice(CATALOG_BYTES)?;
        Ok(Catalog {
            sha256: sha256_hex(CATALOG_BYTES),
            schema_version: document.schema_version,
            entries: document.entries,
        })
    }) {
        Ok(catalog) => Ok(catalog),
        Err(error) => {
            log::error!("Cannot load built-in policy catalog: {error}");
            Err(PolicyError::Unavailable)
        }
    }
}

#[derive(Debug)]
pub enum PolicyError {
    Forbidden,
    NotFound,
    Invalid(String),
    Conflict(i64),
    CatalogMismatch,
    RecoveryNeeded,
    InstanceConflict,
    Unavailable,
    Storage(sqlx::Error),
}

impl From<sqlx::Error> for PolicyError {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<serde_json::Error> for PolicyError {
    fn from(error: serde_json::Error) -> Self {
        log::error!("Invalid serialized policy data: {error}");
        Self::Unavailable
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub defaults: BTreeMap<String, Value>,
    pub enforced: BTreeMap<String, Value>,
}

impl Rules {
    fn validate(&self, catalog: &Catalog) -> Result<(), PolicyError> {
        for (mode, values) in [("default", &self.defaults), ("enforced", &self.enforced)] {
            for (key, value) in values {
                let Some(entry) = catalog.entry(key) else {
                    return Err(PolicyError::Invalid("Unknown setting".into()));
                };
                let available = entry.modes.iter().any(|allowed| allowed == mode);
                let valid = match entry.classification.as_str() {
                    "restrict-only" => mode == "enforced" && entry.allows_value(value),
                    "runtime" => entry.allows_value(value),
                    _ => false,
                };
                if !available || !valid {
                    return Err(PolicyError::Invalid(format!(
                        "{key} does not accept this {mode} value"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize)]
pub struct Scope {
    kind: &'static str,
    id: String,
}

impl Scope {
    fn global() -> Self {
        Self {
            kind: "global",
            id: "all".into(),
        }
    }

    pub fn parse(kind: &str, id: &str) -> Result<Self, PolicyError> {
        match kind {
            "global" if id == "all" => Ok(Self::global()),
            "template" if Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id) => {
                Ok(Self {
                    kind: "template",
                    id: id.into(),
                })
            }
            "group" if Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id) => Ok(Self {
                kind: "group",
                id: id.into(),
            }),
            "device" if valid_device_guid(id) => Ok(Self {
                kind: "device",
                id: id.into(),
            }),
            _ => Err(PolicyError::Invalid("Invalid policy scope".into())),
        }
    }
}

fn valid_device_guid(guid: &str) -> bool {
    (1..=344).contains(&guid.len())
        && BASE64_STANDARD
            .decode(guid)
            .is_ok_and(|bytes| (1..=256).contains(&bytes.len()))
}

fn revision(value: &str) -> Result<i64, PolicyError> {
    value
        .parse::<i64>()
        .ok()
        .filter(|number| *number >= 0 && number.to_string() == value)
        .ok_or_else(|| PolicyError::Invalid("Invalid policy revision".into()))
}

#[derive(Default, Serialize)]
struct ResolvedRules {
    defaults: BTreeMap<String, ResolvedValue>,
    enforced: BTreeMap<String, ResolvedValue>,
}

#[derive(Serialize)]
struct ResolvedValue {
    value: Value,
    scope: Scope,
}

impl ResolvedRules {
    fn layer(&mut self, scope: &Scope, rules: Rules) {
        for (resolved, rules) in [
            (&mut self.defaults, rules.defaults),
            (&mut self.enforced, rules.enforced),
        ] {
            resolved.extend(rules.into_iter().map(|(key, value)| {
                (
                    key,
                    ResolvedValue {
                        value,
                        scope: scope.clone(),
                    },
                )
            }));
        }
    }
}

impl ApiState {
    pub fn policy(&self) -> store::PolicyStore<'_> {
        store::PolicyStore { db: &self.db }
    }
}
