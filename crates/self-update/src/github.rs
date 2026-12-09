//! GitHub Releases source with `mirrors.tonycloud.cn` fallback and strict redirect checks.

use crate::{
    manifest::{
        bundle_asset_name, current_target, parse_and_verify_zip, verify_dev_upload,
        verify_manifest_with_key, verify_release, Release, VerifiedBundle, MAX_MANIFEST_BYTES,
        MAX_SIGNATURE_BYTES, MAX_VERSION_BYTES, MAX_ZIP_BYTES,
    },
    settings::Settings,
    trust,
    version::ServerVersion,
};
use reqwest::{header, redirect::Policy, Client, StatusCode};
use serde::Deserialize;
use std::{collections::HashMap, future::Future, pin::Pin, time::Duration};
use url::Url;

pub const DEFAULT_REPOSITORY: &str = "tony-cloud/rustdesk-server";
pub const DEFAULT_MIRROR_URL: &str = "https://mirrors.tonycloud.cn/";
const DEFAULT_API_BASE: &str = "https://api.github.com";
const MAX_RELEASE_LIST_BYTES: usize = 2 * 1024 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ReleaseSource: Send + Sync {
    fn latest<'a>(
        &'a self,
        current_version: &'a str,
        settings: &'a Settings,
    ) -> BoxFuture<'a, Result<Option<Release>, &'static str>>;

    fn download_bundle<'a>(
        &'a self,
        release: &'a Release,
        settings: &'a Settings,
    ) -> BoxFuture<'a, Result<VerifiedBundle, &'static str>>;
}

pub struct ZipUploadSource {
    bundle: VerifiedBundle,
}

impl ZipUploadSource {
    pub fn from_zip(zip_bytes: &[u8]) -> Result<Self, &'static str> {
        let target = current_target()?;
        Self::from_zip_with(zip_bytes, target, trust::UPDATE_PUBLIC_KEY)
    }

    pub fn from_zip_with(
        zip_bytes: &[u8],
        target: &str,
        public_key: &str,
    ) -> Result<Self, &'static str> {
        let bundle = verify_dev_upload(zip_bytes, target, public_key)?;
        Ok(Self { bundle })
    }

    pub fn release(&self) -> &Release {
        &self.bundle.release
    }
}

impl ReleaseSource for ZipUploadSource {
    fn latest<'a>(
        &'a self,
        _current_version: &'a str,
        _settings: &'a Settings,
    ) -> BoxFuture<'a, Result<Option<Release>, &'static str>> {
        Box::pin(async { Err("check_required") })
    }

    fn download_bundle<'a>(
        &'a self,
        release: &'a Release,
        _settings: &'a Settings,
    ) -> BoxFuture<'a, Result<VerifiedBundle, &'static str>> {
        let expected_manifest = release.manifest.clone();
        let expected_sig = release.signature.clone();
        let bundle = self.bundle.clone();
        Box::pin(async move {
            verify_release(&bundle.release)?;
            if bundle.release.manifest != expected_manifest
                || bundle.release.signature != expected_sig
            {
                return Err("checksum_mismatch");
            }
            Ok(bundle)
        })
    }
}

#[derive(Clone)]
pub struct GitHubSource {
    repository: String,
    token: Option<String>,
    base_url: String,
    mirror_url: Option<String>,
    target: String,
    public_key: String,
    client: Client,
    authenticated_client: Option<Client>,
    allow_http_loopback: bool,
    mirror_host: Option<String>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    id: i64,
    name: String,
    size: i64,
    state: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<GitHubAsset>,
}

pub fn valid_repository(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn redirect_allowed(url: &Url, allow_http_loopback: bool, mirror_host: Option<&str>) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let loopback =
        allow_http_loopback && matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    let scheme_ok = url.scheme() == "https" || (loopback && url.scheme() == "http");
    scheme_ok
        && (matches!(
            host.as_str(),
            "github.com" | "api.github.com" | "mirrors.tonycloud.cn"
        ) || host.ends_with(".githubusercontent.com")
            || mirror_host.is_some_and(|allowed| host == allowed)
            || loopback)
}

fn redirect_policy(allow_http_loopback: bool, mirror_host: Option<String>) -> Policy {
    Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5
            || !redirect_allowed(attempt.url(), allow_http_loopback, mirror_host.as_deref())
        {
            return attempt.error("redirect_refused");
        }
        attempt.follow()
    })
}

impl GitHubSource {
    pub fn new(
        repository: impl Into<String>,
        token: Option<String>,
        mirror_url: Option<String>,
    ) -> Result<Self, &'static str> {
        let target = current_target()?;
        Self::with_options(
            repository.into(),
            token,
            DEFAULT_API_BASE.to_string(),
            mirror_url,
            target.to_string(),
            trust::UPDATE_PUBLIC_KEY.to_string(),
            false,
        )
    }

    pub fn with_options(
        repository: String,
        token: Option<String>,
        base_url: String,
        mirror_url: Option<String>,
        target: String,
        public_key: String,
        allow_http_loopback: bool,
    ) -> Result<Self, &'static str> {
        if !valid_repository(&repository) {
            return Err("invalid_repository");
        }
        let base_url = base_url.trim_end_matches('/').to_string();
        let mirror_url = mirror_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .map(|u| if u.ends_with('/') { u } else { format!("{u}/") });

        let extra_mirror_host = mirror_url
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));

        let build_client = |policy| {
            let mut builder = Client::builder()
                .timeout(Duration::from_secs(600))
                .connect_timeout(Duration::from_secs(20))
                .redirect(policy);
            if allow_http_loopback {
                builder = builder.no_proxy();
            }
            builder.build().map_err(|_| "release_request_failed")
        };
        let client = build_client(redirect_policy(
            allow_http_loopback,
            extra_mirror_host.clone(),
        ))?;
        let token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let authenticated_client = token
            .as_ref()
            .map(|_| build_client(Policy::none()))
            .transpose()?;

        Ok(Self {
            repository,
            token,
            base_url,
            mirror_url,
            target,
            public_key,
            client,
            authenticated_client,
            allow_http_loopback,
            mirror_host: extra_mirror_host,
        })
    }

    fn targets(&self, suffix: &str, use_mirror: bool) -> Vec<(String, bool)> {
        let origin = format!("{}/repos/{}{}", self.base_url, self.repository, suffix);
        let Some(mirror_prefix) = &self.mirror_url else {
            return vec![(origin, true)];
        };
        let stripped = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .unwrap_or(&origin);
        let mirror = format!("{mirror_prefix}{stripped}");
        if use_mirror {
            vec![(mirror, false), (origin, true)]
        } else {
            vec![(origin, true), (mirror, false)]
        }
    }

    async fn fetch_bounded(
        &self,
        url: &str,
        is_origin: bool,
        accept: &str,
        max_bytes: usize,
    ) -> Result<(StatusCode, Vec<u8>), &'static str> {
        let request = |client: &Client, url: &str| {
            client
                .get(url)
                .header(header::ACCEPT, accept)
                .header(header::USER_AGENT, "rustdesk-server-updater")
                .header("X-GitHub-Api-Version", "2022-11-28")
        };
        let mut resp = if let Some((client, token)) = self
            .authenticated_client
            .as_ref()
            .zip(self.token.as_ref())
            .filter(|_| is_origin)
        {
            let resp = request(client, url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_| "release_request_failed")?;
            if matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                let location = resp
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or("release_request_failed")?;
                let next = resp
                    .url()
                    .join(location)
                    .map_err(|_| "release_request_failed")?;
                if !redirect_allowed(&next, self.allow_http_loopback, self.mirror_host.as_deref()) {
                    return Err("release_request_failed");
                }
                request(&self.client, next.as_str())
                    .send()
                    .await
                    .map_err(|_| "release_request_failed")?
            } else {
                resp
            }
        } else {
            request(&self.client, url)
                .send()
                .await
                .map_err(|_| "release_request_failed")?
        };
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok((status, Vec::new()));
        }
        if status != StatusCode::OK {
            return Err("release_request_failed");
        }
        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err("invalid_release");
            }
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| "release_request_failed")? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err("invalid_release");
            }
            out.extend_from_slice(&chunk);
        }
        Ok((status, out))
    }

    async fn get_bytes(
        &self,
        suffix: &str,
        accept: &str,
        max_bytes: usize,
        use_mirror: bool,
        allow_404: bool,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        let mut saw_404 = false;
        for (target, is_origin) in self.targets(suffix, use_mirror) {
            match self
                .fetch_bounded(&target, is_origin, accept, max_bytes)
                .await
            {
                Ok((StatusCode::OK, data)) => return Ok(Some(data)),
                Ok((StatusCode::NOT_FOUND, _)) if allow_404 => {
                    saw_404 = true;
                }
                _ => continue,
            }
        }
        if saw_404 && allow_404 {
            return Ok(None);
        }
        Err("release_request_failed")
    }

    async fn fetch_asset(
        &self,
        asset_id: i64,
        max_bytes: usize,
        use_mirror: bool,
    ) -> Result<Vec<u8>, &'static str> {
        let suffix = format!("/releases/assets/{asset_id}");
        self.get_bytes(
            &suffix,
            "application/octet-stream",
            max_bytes,
            use_mirror,
            false,
        )
        .await?
        .ok_or("release_request_failed")
    }
}

impl ReleaseSource for GitHubSource {
    fn latest<'a>(
        &'a self,
        current_version: &'a str,
        settings: &'a Settings,
    ) -> BoxFuture<'a, Result<Option<Release>, &'static str>> {
        Box::pin(async move {
            let is_dev_channel = settings.channel == "dev";
            let suffix = if is_dev_channel {
                "/releases?per_page=100"
            } else {
                "/releases/latest"
            };
            let Some(data) = self
                .get_bytes(
                    suffix,
                    "application/vnd.github+json",
                    MAX_RELEASE_LIST_BYTES,
                    settings.use_mirror,
                    !is_dev_channel,
                )
                .await?
            else {
                return Ok(None);
            };

            let releases: Vec<GitHubRelease> = if is_dev_channel {
                serde_json::from_slice(&data).map_err(|_| "invalid_release")?
            } else {
                let single: GitHubRelease =
                    serde_json::from_slice(&data).map_err(|_| "invalid_release")?;
                vec![single]
            };

            let current_parsed = ServerVersion::parse(current_version);
            let mut selected: Option<(&GitHubRelease, ServerVersion)> = None;

            for rel in &releases {
                if rel.draft {
                    continue;
                }
                let Some(ver) = ServerVersion::parse(&rel.tag_name) else {
                    continue;
                };
                if !is_dev_channel && (rel.prerelease || ver.is_dev()) {
                    continue;
                }
                if let Some(cur) = &current_parsed {
                    if &ver <= cur {
                        continue;
                    }
                }
                match &selected {
                    Some((_, best_ver)) if &ver <= best_ver => {}
                    _ => selected = Some((rel, ver)),
                }
            }

            let Some((selected_rel, _)) = selected else {
                return Ok(None);
            };

            let mut assets: HashMap<&str, &GitHubAsset> = HashMap::new();
            for asset in &selected_rel.assets {
                if assets.insert(asset.name.as_str(), asset).is_some() {
                    return Err("invalid_release");
                }
            }

            let zip_name = bundle_asset_name(&self.target);
            let manifest_name = format!("{zip_name}.manifest.json");
            let sig_name = format!("{zip_name}.sig");

            for needed in [
                zip_name.as_str(),
                "VERSION",
                manifest_name.as_str(),
                sig_name.as_str(),
            ] {
                let Some(a) = assets.get(needed) else {
                    return Err("missing_release_asset");
                };
                if a.id <= 0 || a.state != "uploaded" || a.size <= 0 {
                    return Err("missing_release_asset");
                }
            }

            let zip_asset = assets[zip_name.as_str()];
            if zip_asset.size as u64 > MAX_ZIP_BYTES {
                return Err("invalid_release");
            }

            let manifest_bytes = self
                .fetch_asset(
                    assets[manifest_name.as_str()].id,
                    MAX_MANIFEST_BYTES as usize,
                    settings.use_mirror,
                )
                .await?;
            let sig_bytes = self
                .fetch_asset(
                    assets[sig_name.as_str()].id,
                    MAX_SIGNATURE_BYTES as usize,
                    settings.use_mirror,
                )
                .await?;
            let mut release = verify_manifest_with_key(
                &self.public_key,
                &manifest_bytes,
                &sig_bytes,
                &self.target,
            )?;

            let version_bytes = self
                .fetch_asset(
                    assets["VERSION"].id,
                    MAX_VERSION_BYTES as usize,
                    settings.use_mirror,
                )
                .await?;
            let version_text = std::str::from_utf8(&version_bytes)
                .map_err(|_| "version_mismatch")?
                .trim();
            if version_text != release.version || selected_rel.tag_name != release.version {
                return Err("version_mismatch");
            }
            if !is_dev_channel && release.channel != "stable" {
                return Err("invalid_release");
            }
            release.asset_id = Some(zip_asset.id);
            release.asset_size = Some(zip_asset.size as u64);
            Ok(Some(release))
        })
    }

    fn download_bundle<'a>(
        &'a self,
        release: &'a Release,
        settings: &'a Settings,
    ) -> BoxFuture<'a, Result<VerifiedBundle, &'static str>> {
        Box::pin(async move {
            verify_release(release)?;
            let asset_id = release.asset_id.ok_or("download_failed")?;
            let max_bytes = release
                .asset_size
                .map(|s| s.min(MAX_ZIP_BYTES))
                .unwrap_or(MAX_ZIP_BYTES) as usize;
            let suffix = format!("/releases/assets/{asset_id}");
            for (target, is_origin) in self.targets(&suffix, settings.use_mirror) {
                let Ok((StatusCode::OK, zip_bytes)) = self
                    .fetch_bounded(&target, is_origin, "application/octet-stream", max_bytes)
                    .await
                else {
                    continue;
                };
                if let Some(expected_size) = release.asset_size {
                    if zip_bytes.len() as u64 != expected_size {
                        continue;
                    }
                }
                match parse_and_verify_zip(
                    &zip_bytes,
                    &self.target,
                    &self.public_key,
                    Some(release),
                ) {
                    Ok(bundle) => return Ok(bundle),
                    Err(_) => continue,
                }
            }
            Err("download_failed")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::build_signed_test_bundle;
    use sodiumoxide::crypto::sign::Seed;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    type CapturedAuth = Arc<Mutex<Vec<(String, Option<String>)>>>;

    async fn start_mock_server(
        routes: HashMap<String, Vec<u8>>,
        captured_auth: CapturedAuth,
        redirect: Option<(&'static str, &'static str)>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let routes = routes.clone();
                let captured = captured_auth.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let auth = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                        .map(|l| l.to_string());
                    captured.lock().unwrap().push((path.clone(), auth));
                    if let Some((_, to)) = redirect.filter(|(from, _)| path == *from) {
                        let header = format!(
                            "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(header.as_bytes()).await;
                    } else if let Some(body) = routes.get(&path) {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(header.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn checks_and_downloads_with_mirror_fallback_and_no_token_leak() {
        let seed = Seed([22u8; 32]);
        let (pk, manifest, sig, zip) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2",
            "stable",
            "linux-amd64",
            b"hbbs-v2",
            b"hbbr-v2",
            b"utils-v2",
        );

        let release_json = serde_json::json!({
            "tag_name": "v1.1.16-tony.2",
            "draft": false,
            "prerelease": false,
            "assets": [
                {"id": 10, "name": "rustdesk-server-update-linux-amd64.zip", "size": zip.len(), "state": "uploaded"},
                {"id": 11, "name": "rustdesk-server-update-linux-amd64.zip.manifest.json", "size": manifest.len(), "state": "uploaded"},
                {"id": 12, "name": "rustdesk-server-update-linux-amd64.zip.sig", "size": sig.len(), "state": "uploaded"},
                {"id": 13, "name": "VERSION", "size": "v1.1.16-tony.2\n".len(), "state": "uploaded"}
            ]
        });

        let origin_routes: HashMap<String, Vec<u8>> = HashMap::new(); // origin fails with 404
        let origin_auth = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let origin_url = start_mock_server(origin_routes, origin_auth, None).await;
        let origin_host = origin_url.strip_prefix("http://").unwrap();

        let mut mirror_routes = HashMap::new();
        mirror_routes.insert(
            format!("/{origin_host}/repos/tony-cloud/rustdesk-server/releases/latest"),
            serde_json::to_vec(&release_json).unwrap(),
        );
        mirror_routes.insert(
            format!("/{origin_host}/repos/tony-cloud/rustdesk-server/releases/assets/10"),
            zip.clone(),
        );
        mirror_routes.insert(
            format!("/{origin_host}/repos/tony-cloud/rustdesk-server/releases/assets/11"),
            manifest,
        );
        mirror_routes.insert(
            format!("/{origin_host}/repos/tony-cloud/rustdesk-server/releases/assets/12"),
            sig,
        );
        mirror_routes.insert(
            format!("/{origin_host}/repos/tony-cloud/rustdesk-server/releases/assets/13"),
            b"v1.1.16-tony.2\n".to_vec(),
        );
        let mirror_auth = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mirror_url = start_mock_server(mirror_routes, mirror_auth.clone(), None).await;

        let source = GitHubSource::with_options(
            "tony-cloud/rustdesk-server".to_string(),
            Some("ghp_secret_token".to_string()),
            origin_url,
            Some(mirror_url),
            "linux-amd64".to_string(),
            pk,
            true,
        )
        .unwrap();

        let settings = Settings {
            channel: "stable".to_string(),
            use_mirror: true,
            auto_update: false,
            check_interval_seconds: 86400,
        };
        let release = source
            .latest("1.1.16-tony.1", &settings)
            .await
            .unwrap()
            .expect("expected release");
        assert_eq!(release.version, "v1.1.16-tony.2");

        let bundle = source.download_bundle(&release, &settings).await.unwrap();
        assert_eq!(bundle.binaries["hbbs"], b"hbbs-v2");
        assert_eq!(bundle.binaries["hbbr"], b"hbbr-v2");
        assert_eq!(bundle.binaries["rustdesk-utils"], b"utils-v2");

        // Verify the GitHub token was NEVER sent to the mirror
        for (_, auth) in mirror_auth.lock().unwrap().iter() {
            assert!(auth.is_none(), "token leaked to mirror!");
        }
    }

    #[tokio::test]
    async fn strips_token_on_same_origin_redirect() {
        let captured_auth = Arc::new(Mutex::new(Vec::new()));
        let url = start_mock_server(
            HashMap::from([("/download".to_string(), b"asset".to_vec())]),
            captured_auth.clone(),
            Some(("/redirect", "/download")),
        )
        .await;
        let source = GitHubSource::with_options(
            "tony-cloud/rustdesk-server".to_string(),
            Some("test-token".to_string()),
            url.clone(),
            None,
            "linux-amd64".to_string(),
            trust::UPDATE_PUBLIC_KEY.to_string(),
            true,
        )
        .unwrap();
        assert_eq!(
            source
                .fetch_bounded(
                    &format!("{url}/redirect"),
                    true,
                    "application/octet-stream",
                    16
                )
                .await
                .unwrap(),
            (StatusCode::OK, b"asset".to_vec())
        );
        let captured = captured_auth.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert!(captured[0]
            .1
            .as_ref()
            .unwrap()
            .ends_with("Bearer test-token"));
        assert_eq!(captured[1], ("/download".to_string(), None));
    }
}
