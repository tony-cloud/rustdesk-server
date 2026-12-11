// Copyright (c) 2024 Ronan LE MEILLAT for SCTG Development
//
// This file is part of the SCTGDesk project.
//
// SCTGDesk is free software: you can redistribute it and/or modify
// it under the terms of the Affero General Public License version 3 as
// published by the Free Software Foundation.
//
// SCTGDesk is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// Affero General Public License for more details.
//
// You should have received a copy of the Affero General Public License
// along with SCTGDesk. If not, see <https://www.gnu.org/licenses/agpl-3.0.html>.
pub mod address_book;
mod bearer;
mod tokens;

pub mod get_host;
pub mod types;

pub use bearer::{
    AuthCredential, BearerAuthToken, CookieAuthToken, IntoCredential, IntoToken, MixedAuthToken,
    API_KEY_LEN, API_KEY_PREFIX,
};
pub use tokens::Token;
// pub use address_book::AddressBook;
pub use types::*;
use uuid::Uuid;

#[macro_export]
macro_rules! unwrap_or_return {
    ($optval:expr) => {
        match $optval {
            Ok(val) => val,
            Err(err) => {
                log::debug!("ERR in unwrap_or_return: {:?}", &err);
                return err;
            }
        }
    };
}

#[macro_export]
macro_rules! include_svg_as_base64 {
    ($path:expr) => {{
        use ::base64::prelude::{Engine as _, BASE64_STANDARD};
        let svg_data = include_bytes!($path);
        let base64 = BASE64_STANDARD.encode(svg_data);
        format!("data:image/svg+xml;base64,{}", base64)
    }};
}

#[macro_export]
macro_rules! include_png_as_base64 {
    ($path:expr) => {{
        use ::base64::prelude::{Engine as _, BASE64_STANDARD};
        let svg_data = include_bytes!($path);
        let base64 = BASE64_STANDARD.encode(svg_data);
        format!("data:image/png;base64,{}", base64)
    }};
}

pub fn guid_into_uuid(guid: Vec<u8>) -> Option<String> {
    let guid_u8: Result<[u8; 16], _> = guid.try_into();
    if guid_u8.is_err() {
        log::error!("get_ab_personal_guid error: {:?}", guid_u8);
        return None;
    }
    let guid_u8: [u8; 16] = guid_u8.unwrap();
    let guid = Uuid::from_bytes(guid_u8).to_string();
    Some(guid)
}

pub fn uuid_into_guid(uuid: &str) -> Option<Vec<u8>> {
    let uuid = Uuid::parse_str(uuid);
    if uuid.is_err() {
        log::error!("uuid_into_guid error: {:?}", uuid);
        return None;
    }
    let uuid = uuid.unwrap();
    let guid = uuid.as_bytes().to_vec();
    Some(guid)
}

/// Parse an IP address (optionally bracketed or with a port) and unwrap
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` / `::ffff:xxxx:yyyy`) to plain IPv4.
pub fn parse_canonical_ip(raw: &str) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, SocketAddr};

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ip = if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        sa.ip()
    } else {
        let unwrapped = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        let without_zone = unwrapped.split('%').next().unwrap_or(unwrapped);
        without_zone.parse::<IpAddr>().ok()?
    };
    Some(match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    })
}

/// Normalize an IP string so IPv4-mapped IPv6 values like `::ffff:1.2.3.4` display as `1.2.3.4`.
pub fn normalize_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    match parse_canonical_ip(trimmed) {
        Some(ip) => ip.to_string(),
        None => trimmed.to_string(),
    }
}

/// Returns `true` when `raw` is invalid or belongs to a private, loopback, link-local,
/// CGNAT, multicast, documentation, or reserved range that should never be sent to an
/// external geolocation service.
pub fn is_private_or_special_ip(raw: &str) -> bool {
    use std::net::IpAddr;

    let Some(ip) = parse_canonical_ip(raw) else {
        return true;
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            let is_reserved = octets[0] == 0 || octets[0] >= 240;
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat
                || is_reserved
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_doc
        }
    }
}

#[cfg(test)]
mod ip_tests {
    use super::*;

    #[test]
    fn normalizes_ipv4_mapped_ipv6_and_socket_addrs() {
        assert_eq!(normalize_ip("::ffff:123.90.6.78"), "123.90.6.78");
        assert_eq!(normalize_ip("::FFFF:192.168.1.5"), "192.168.1.5");
        assert_eq!(normalize_ip("::ffff:7b5a:064e"), "123.90.6.78");
        assert_eq!(normalize_ip("[::ffff:8.8.8.8]:21116"), "8.8.8.8");
        assert_eq!(normalize_ip("8.8.8.8:21116"), "8.8.8.8");
        assert_eq!(normalize_ip("2001:4860:4860::8888"), "2001:4860:4860::8888");
        assert_eq!(normalize_ip("  "), "");
    }

    #[test]
    fn detects_private_and_public_ips() {
        assert!(is_private_or_special_ip("192.168.1.1"));
        assert!(is_private_or_special_ip("::ffff:10.0.0.5"));
        assert!(is_private_or_special_ip("100.64.0.1"));
        assert!(is_private_or_special_ip("127.0.0.1"));
        assert!(is_private_or_special_ip("fe80::1"));
        assert!(is_private_or_special_ip("fc00::1"));
        assert!(is_private_or_special_ip("not-an-ip"));
        assert!(!is_private_or_special_ip("8.8.8.8"));
        assert!(!is_private_or_special_ip("::ffff:123.90.6.78"));
        assert!(!is_private_or_special_ip("2001:4860:4860::8888"));
    }
}
