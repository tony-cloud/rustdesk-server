//! Version parsing and ordering for `rustdesk-server` releases.
//!
//! Supported formats:
//! - Stable: `v1.1.16-tony.1`, `1.1.16-tony.2`, `v1.2.0`
//! - Dev: `v1.1.16-tony.2-dev.20261207120000.g425b192abcd`, `v1.2.0-dev.20261207120000.g425b192abcd`
//!
//! Ordering ensures `v1.1.16-tony.1 < v1.1.16-tony.2-dev.<ts>.g<sha> < v1.1.16-tony.2`.

use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreIdent {
    Num(u64),
    Alpha(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreIdent::Num(a), PreIdent::Num(b)) => a.cmp(b),
            (PreIdent::Num(_), PreIdent::Alpha(_)) => Ordering::Less,
            (PreIdent::Alpha(_), PreIdent::Num(_)) => Ordering::Greater,
            (PreIdent::Alpha(a), PreIdent::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub tony_rev: Option<u64>,
    dev_raw: Option<String>,
    dev_idents: Option<Vec<PreIdent>>,
}

impl ServerVersion {
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return None;
        }
        let s = trimmed.strip_prefix('v').unwrap_or(trimmed);

        let (base_and_tony, dev_raw) = match s.find("-dev.") {
            Some(idx) => {
                let tail = &s[idx + 5..];
                if tail.is_empty() {
                    return None;
                }
                (&s[..idx], Some(tail.to_string()))
            }
            None => (s, None),
        };

        let (base, tony_rev) = match base_and_tony.split_once("-tony.") {
            Some((b, rev_str)) => {
                if rev_str.is_empty()
                    || !rev_str.bytes().all(|c| c.is_ascii_digit())
                    || rev_str.starts_with('0')
                {
                    return None;
                }
                let rev: u64 = rev_str.parse().ok()?;
                if rev == 0 {
                    return None;
                }
                (b, Some(rev))
            }
            None => {
                // Reject any unknown prerelease suffix (e.g. `-rc.1` or `-alpha.1`)
                if base_and_tony.contains('-') {
                    return None;
                }
                (base_and_tony, None)
            }
        };

        let mut parts = base.split('.');
        let major = parse_num_part(parts.next()?)?;
        let minor = parse_num_part(parts.next()?)?;
        let patch = parse_num_part(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }

        let dev_idents = match &dev_raw {
            Some(raw) => {
                let mut idents = Vec::new();
                for part in raw.split('.') {
                    if part.is_empty()
                        || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return None;
                    }
                    if part.bytes().all(|b| b.is_ascii_digit()) {
                        let n = part.parse::<u64>().ok()?;
                        idents.push(PreIdent::Num(n));
                    } else {
                        idents.push(PreIdent::Alpha(part.to_string()));
                    }
                }
                if idents.is_empty() {
                    return None;
                }
                Some(idents)
            }
            None => None,
        };

        Some(Self {
            major,
            minor,
            patch,
            tony_rev,
            dev_raw,
            dev_idents,
        })
    }

    pub fn is_dev(&self) -> bool {
        self.dev_raw.is_some()
    }

    pub fn is_stable(&self) -> bool {
        self.dev_raw.is_none()
    }

    /// Canonical display/manifest string with leading `v` (e.g. `v1.1.16-tony.1`).
    pub fn canonical(&self) -> String {
        format!("v{}", self.bare())
    }

    /// Bare Cargo-style version string without leading `v` (e.g. `1.1.16-tony.1`).
    pub fn bare(&self) -> String {
        let mut out = format!("{}.{}.{}", self.major, self.minor, self.patch);
        if let Some(rev) = self.tony_rev {
            out.push_str(&format!("-tony.{rev}"));
        }
        if let Some(dev) = &self.dev_raw {
            out.push_str("-dev.");
            out.push_str(dev);
        }
        out
    }
}

fn parse_num_part(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

impl Ord for ServerVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| self.tony_rev.cmp(&other.tony_rev))
            .then_with(|| match (&self.dev_idents, &other.dev_idents) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for ServerVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ServerVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

/// Normalize a version string into canonical `v...` form if valid, else return trimmed input.
pub fn normalize_version(raw: &str) -> String {
    ServerVersion::parse(raw)
        .map(|v| v.canonical())
        .unwrap_or_else(|| raw.trim().to_string())
}

/// Returns true iff `candidate` is valid and strictly newer than `current` (when `current` is valid).
pub fn is_strictly_newer(candidate: &str, current: &str) -> bool {
    let Some(cand) = ServerVersion::parse(candidate) else {
        return false;
    };
    match ServerVersion::parse(current) {
        Some(cur) => cand > cur,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stable_and_dev_versions() {
        let v1 = ServerVersion::parse("1.1.16-tony.1").unwrap();
        assert!(v1.is_stable());
        assert_eq!(v1.canonical(), "v1.1.16-tony.1");
        assert_eq!(v1.bare(), "1.1.16-tony.1");

        let v1_v = ServerVersion::parse("v1.1.16-tony.1").unwrap();
        assert_eq!(v1, v1_v);

        let dev1 = ServerVersion::parse("v1.1.16-tony.2-dev.20261207120000.g425b192abcd").unwrap();
        assert!(dev1.is_dev());
        assert_eq!(
            dev1.canonical(),
            "v1.1.16-tony.2-dev.20261207120000.g425b192abcd"
        );

        let dev2 = ServerVersion::parse("v1.1.16-tony.2-dev.20261207130000.g111111111111").unwrap();
        let v2 = ServerVersion::parse("v1.1.16-tony.2").unwrap();
        let v10 = ServerVersion::parse("v1.1.16-tony.10").unwrap();

        assert!(v1 < dev1);
        assert!(dev1 < dev2);
        assert!(dev2 < v2);
        assert!(v2 < v10);
    }

    #[test]
    fn rejects_invalid_versions() {
        for bad in [
            "",
            "abc",
            "v1.2",
            "v1.1.16-tony.0",
            "v1.1.16-tony.01",
            "v1.1.16-alpha.1",
            "v1.1.16-tony.1-dev.",
            "v1.1.16-tony.1-dev..a",
            "v01.1.16-tony.1",
        ] {
            assert!(
                ServerVersion::parse(bad).is_none(),
                "expected None for {bad}"
            );
        }
    }
}
