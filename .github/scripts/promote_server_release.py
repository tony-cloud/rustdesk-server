"""Promote a verified candidate to a GitHub draft from the main-branch workflow."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen
import zipfile


REPO = "tony-cloud/rustdesk-server"
DEFAULT_BRANCH = "main"
API = f"https://api.github.com/repos/{REPO}"
UPLOAD_API = f"https://uploads.github.com/repos/{REPO}"
REPO_URL = f"https://github.com/{REPO}"
RELEASE_WORKFLOW = ".github/workflows/release.yml"
CI_WORKFLOW = ".github/workflows/ci.yml"
PROMOTER_WORKFLOW = ".github/workflows/release-promote.yml"
PROMOTER_PATHS = {
    PROMOTER_WORKFLOW,
    ".github/scripts/promote_server_release.py",
    ".github/scripts/test_promote_server_release.py",
}
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
TAG = re.compile(r"v([0-9]+\.[0-9]+\.[0-9]+)-tony\.([1-9][0-9]*)")

NATIVE_TARGETS = [(os_name, arch) for os_name in ("windows", "macos") for arch in ("x86_64", "aarch64")]
LINUX_ARCHES = {
    "amd64": ("amd64", "x86_64"),
    "arm64": ("arm64", "aarch64"),
    "armv7": ("armhf", "armv7hl"),
}
OPENWRT_ARCHES = {
    "amd64": ("x86_64",),
    "arm64": ("aarch64_generic", "aarch64_cortex-a53", "aarch64_cortex-a72", "aarch64_cortex-a76"),
    "armv7": ("arm_cortex-a7_neon-vfpv4", "arm_cortex-a7_vfpv4", "arm_cortex-a9", "arm_cortex-a15_neon-vfpv4"),
    "mips": ("mips_24kc", "mips_4kec"),
    "mipsel": ("mipsel_24kc", "mipsel_74kc"),
}
RELEASE_JOBS = {
    "validate": "success",
    "publish": "skipped",
    **{f"packages / {arch}": "success" for arch in LINUX_ARCHES},
    **{f"packages / {arch} (OpenWrt)": "success" for arch in ("mips", "mipsel")},
    **{f"binaries / {os_name} {arch}": "success" for os_name, arch in NATIVE_TARGETS},
}
CI_JOBS = dict.fromkeys(("fmt, clippy, build, test", "web console and API docs", "cargo audit"), "success")
NATIVE_SUMS = "SHA256SUMS-windows-macos"
SOURCE_ARTIFACTS = "SOURCE_ARTIFACTS.json"
GIB = 1024**3
MAX_ASSET_BYTES = 2 * GIB
MAX_WRAPPER_BYTES = 4 * GIB
MAX_PROMOTION_BYTES = 10 * GIB
MAX_METADATA_BYTES = 64 * 1024
DISK_RESERVE_BYTES = 256 * 1024**2


class PromotionError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PromotionError(message)


def positive_id(value):
    return type(value) is int and value > 0


def timestamp(value):
    try:
        result = datetime.fromisoformat(value)
    except (TypeError, ValueError) as error:
        raise PromotionError("GitHub returned an invalid timestamp") from error
    require(result.tzinfo is not None, "GitHub timestamp is missing a timezone")
    return result


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class GitHub:
    def __init__(self, token):
        self.opener = build_opener(NoRedirect())
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def request(self, path, *, method="GET", data=None, headers=None, missing=False, upload=False):
        url = (UPLOAD_API if upload else API) + path
        request = Request(url, data=data, headers=self.headers | (headers or {}), method=method)
        try:
            with self.opener.open(request, timeout=120) as response:
                return json.load(response)
        except HTTPError as error:
            with error:
                if missing and error.code == 404:
                    return None
                message = error.read(4096).decode("utf-8", errors="replace")
                raise PromotionError(f"GitHub {method} {path} returned HTTP {error.code}: {message}") from error
        except URLError as error:
            raise PromotionError(f"GitHub {method} {path} failed: {error.reason}") from error

    def pages(self, path, collection=None, **query):
        page = 1
        while True:
            params = urlencode(dict(query, per_page=100, page=page))
            data = self.request(f"{path}?{params}")
            values = data[collection] if collection else data
            yield from values
            if len(values) < 100:
                return
            page += 1

    def download_artifact(self, artifact_id, destination, size):
        # GitHub redirects to a short-lived signed URL. Only the initial request needs the token.
        request = Request(f"{API}/actions/artifacts/{artifact_id}/zip", headers=self.headers)
        try:
            with self.opener.open(request, timeout=120) as source, destination.open("xb") as target:
                copy_exact(source, target, size, f"Artifact {artifact_id}")
            return
        except HTTPError as error:
            with error:
                require(error.code == 302, f"Artifact {artifact_id} download returned HTTP {error.code}")
                location = error.headers.get("Location", "")
        except URLError as error:
            raise PromotionError(f"Artifact {artifact_id} download failed") from error

        host = urlsplit(location)
        require(
            host.scheme == "https" and host.hostname and not host.username and not host.password,
            f"Artifact {artifact_id} returned an invalid download URL",
        )
        try:
            with urlopen(location, timeout=120) as source, destination.open("xb") as target:
                copy_exact(source, target, size, f"Artifact {artifact_id}")
        except OSError as error:
            raise PromotionError(f"Artifact {artifact_id} signed download failed") from error

    def create_ref(self, tag, source_sha):
        data = json.dumps({"ref": f"refs/tags/{tag}", "sha": source_sha}).encode()
        self.request("/git/refs", method="POST", data=data, headers={"Content-Type": "application/json"})

    def create_draft(self, tag, source_sha, notes):
        data = json.dumps({
            "tag_name": tag, "target_commitish": source_sha, "name": tag, "body": notes, "draft": True,
        }).encode()
        return self.request(
            "/releases", method="POST", data=data, headers={"Content-Type": "application/json"},
        )

    def upload_asset(self, release_id, path, size):
        query = urlencode({"name": path.name})
        with path.open("rb") as contents:
            asset = self.request(
                f"/releases/{release_id}/assets?{query}", method="POST", data=contents, upload=True,
                headers={"Content-Type": "application/octet-stream", "Content-Length": str(size)},
            )
        require(asset.get("name") == path.name and asset.get("size") == size,
                f"GitHub stored {path.name} under a different name or size")


@dataclass(frozen=True)
class Run:
    id: int
    attempt: int
    branch: str
    started_at: datetime


def workflow_id(api, path):
    workflow = api.request(f"/actions/workflows/{Path(path).name}")
    require(workflow.get("path") == path and positive_id(workflow.get("id")), f"Cannot identify workflow {path}")
    return workflow["id"]


def verify_run(api, repository_id, run_id, source_sha, workflow, expected_workflow_id, event):
    row = api.request(f"/actions/runs/{run_id}")
    require(row.get("id") == run_id and row.get("head_sha") == source_sha,
            f"Run {run_id} does not use source SHA {source_sha}")
    for field in ("repository", "head_repository"):
        repo = row.get(field) or {}
        require(repo.get("id") == repository_id and repo.get("full_name") == REPO,
                f"Run {run_id} has the wrong {field}")
    require(row.get("workflow_id") == expected_workflow_id and row.get("path") == workflow and row.get("event") == event,
            f"Run {run_id} was not a {event} run of {workflow}")
    require(row.get("status") == "completed" and row.get("conclusion") == "success",
            f"Run {run_id} has not completed successfully")
    attempt = row.get("run_attempt")
    require(positive_id(attempt), f"Run {run_id} does not report a valid attempt")
    branch = row.get("head_branch")
    require(isinstance(branch, str) and branch, f"Run {run_id} does not report a head branch")

    attempt_row = api.request(f"/actions/runs/{run_id}/attempts/{attempt}")
    require(
        attempt_row.get("id") == run_id and attempt_row.get("run_attempt") == attempt
        and attempt_row.get("head_sha") == source_sha and attempt_row.get("status") == "completed"
        and attempt_row.get("conclusion") == "success",
        f"Run {run_id} attempt {attempt} does not match the successful source run",
    )
    return Run(run_id, attempt, branch, timestamp(attempt_row.get("run_started_at")))


def verify_jobs(api, run, expected):
    jobs = api.pages(f"/actions/runs/{run.id}/attempts/{run.attempt}/jobs", "jobs")
    seen = set()
    for job in jobs:
        name = job.get("name")
        require(name in expected and name not in seen, f"Run {run.id} has an unexpected or duplicate job: {name}")
        require(job.get("status") == "completed" and job.get("conclusion") == expected[name],
                f"Run {run.id} job {name} must be {expected[name]}, got {job.get('conclusion')}")
        seen.add(name)
    require(seen == expected.keys(), f"Run {run.id} is missing jobs: {sorted(expected.keys() - seen)}")


def verify_main_ci(api, repository_id, source_sha):
    ci_id = workflow_id(api, CI_WORKFLOW)
    runs = api.pages(f"/actions/workflows/{ci_id}/runs", "workflow_runs",
                     head_sha=source_sha, branch=DEFAULT_BRANCH, event="push")
    latest = max(runs, key=lambda row: (timestamp(row.get("created_at")), row["id"]), default=None)
    require(latest is not None, f"No main push CI run for {source_sha}")
    require(positive_id(latest.get("id")), "Main CI did not return a valid run ID")
    run = verify_run(api, repository_id, latest["id"], source_sha, CI_WORKFLOW, ci_id, "push")
    require(run.branch == DEFAULT_BRANCH, f"CI run {run.id} did not run from main")
    verify_jobs(api, run, CI_JOBS)
    return run


def verify_ref(api, ref, source_sha, *, missing=False):
    row = api.request(f"/git/ref/{quote(ref, safe='/')}", missing=missing)
    if row is None and missing:
        return False
    obj = row.get("object", {})
    require(row.get("ref") == f"refs/{ref}" and obj.get("type") == "commit" and obj.get("sha") == source_sha,
            f"refs/{ref} does not point directly to commit {source_sha}")
    return True


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def verify_source(source_sha, promoter_sha, tag):
    require(git("rev-parse", "HEAD").strip() == promoter_sha, "Checkout does not match the trusted promoter SHA")
    try:
        git("merge-base", "--is-ancestor", source_sha, promoter_sha)
    except subprocess.CalledProcessError as error:
        raise PromotionError("Source commit is not reachable from the trusted main checkout") from error
    changes = git("diff", "--no-renames", "--name-status", "-z", source_sha, promoter_sha, "--").split("\0")[:-1]
    unexpected = [path for status, path in zip(changes[::2], changes[1::2]) if status != "A" or path not in PROMOTER_PATHS]
    require(not unexpected, f"Main has changes beyond newly added promoter files: {unexpected}")
    version = tomllib.loads(git("show", f"{source_sha}:Cargo.toml"))["package"]["version"]
    require(f"v{version}" == tag, f"Tag {tag} does not match the source Cargo.toml version {version}")


def wrapper_inventory(tag):
    version = tag.removeprefix("v")
    upstream, increment = TAG.fullmatch(tag).groups()
    apk_version = f"{upstream}.{11 + int(increment)}"
    package_version = version.replace("-", "~")
    wrappers = {}
    for arch, openwrt_arches in OPENWRT_ARCHES.items():
        files = {f"SHA256SUMS-{arch}"}
        for package in ("hbbs", "hbbr", "utils"):
            prefix = f"sctgdesk-server-{package}"
            files.update(f"{prefix}_{apk_version}_{openwrt}.apk" for openwrt in openwrt_arches)
            if arch in LINUX_ARCHES:
                deb_arch, rpm_arch = LINUX_ARCHES[arch]
                files.add(f"{prefix}_{package_version}_{deb_arch}.deb")
                files.add(f"{prefix}-{package_version}-1.{rpm_arch}.rpm")
        if arch in LINUX_ARCHES:
            files.add(f"rustdesk-server-{tag}-linux-{arch}.tar.gz")
        wrappers[f"packages-{arch}"] = files
    for os_name, arch in NATIVE_TARGETS:
        wrappers[f"binaries-{os_name}-{arch}"] = {f"rustdesk-server-{version}-{os_name}-{arch}.zip"}
    return wrappers


def candidate_artifacts(api, repository_id, candidate, source_sha, expected):
    rows = api.pages(f"/actions/runs/{candidate.id}/artifacts", "artifacts")
    artifacts = {}
    ids = set()
    now = datetime.now(timezone.utc)
    for row in rows:
        name = row.get("name")
        artifact_id = row.get("id")
        require(name in expected and name not in artifacts, f"Unexpected or duplicate artifact: {name}")
        require(positive_id(artifact_id) and artifact_id not in ids, f"Invalid or duplicate artifact ID for {name}")
        size = row.get("size_in_bytes")
        require(positive_id(size) and size <= MAX_WRAPPER_BYTES, f"Artifact {name} has an invalid or oversized ZIP size")
        require(row.get("expired") is False and timestamp(row.get("expires_at")) > now,
                f"Artifact {name} is expired")
        require(DIGEST.fullmatch(row.get("digest") or ""), f"Artifact {name} is missing its GitHub SHA-256 digest")
        run = row.get("workflow_run") or {}
        require(run.get("id") == candidate.id and run.get("repository_id") == repository_id
                and run.get("head_repository_id") == repository_id and run.get("head_sha") == source_sha
                and run.get("head_branch") == candidate.branch,
                f"Artifact {name} does not belong to the exact candidate run and source")
        require(timestamp(row.get("created_at")) >= candidate.started_at,
                f"Artifact {name} predates candidate attempt {candidate.attempt}")
        artifacts[name] = row
        ids.add(artifact_id)
    require(artifacts.keys() == expected.keys(), f"Missing artifact wrappers: {sorted(expected.keys() - artifacts.keys())}")
    require(sum(row["size_in_bytes"] for row in artifacts.values()) <= MAX_PROMOTION_BYTES,
            "Artifact ZIPs exceed the promotion size limit")
    return artifacts


def sha256(path):
    with path.open("rb") as contents:
        return hashlib.file_digest(contents, "sha256").hexdigest()


def copy_exact(source, target, size, label):
    remaining = size
    while remaining:
        chunk = source.read(min(remaining, 1024 * 1024))
        require(chunk, f"{label} ended before its expected size")
        target.write(chunk)
        remaining -= len(chunk)
    require(not source.read(1), f"{label} exceeds its expected size")


def require_space(path, size, label):
    require(size + DISK_RESERVE_BYTES <= shutil.disk_usage(path).free, f"Insufficient disk space for {label}")


def extract_wrapper(archive, destination, expected, remaining=MAX_PROMOTION_BYTES):
    # ZipFile reads the whole central directory. Check the bounded ZIP or ZIP64 end record first.
    with archive.open("rb") as raw:
        directory = zipfile._EndRecData(raw)
    require(directory is not None and 0 < directory[zipfile._ECD_SIZE] <= MAX_METADATA_BYTES
            and directory[zipfile._ECD_ENTRIES_TOTAL] == len(expected),
            f"{archive.name} has an invalid ZIP entry count or directory size")
    with zipfile.ZipFile(archive) as wrapper:
        members = {}
        for item in wrapper.infolist():
            name = item.orig_filename
            file_type = stat.S_IFMT(item.external_attr >> 16)
            require(name in expected, f"{archive.name} contains an unexpected or unsafe path: {name!r}")
            require(name not in members, f"{archive.name} contains duplicate file {name}")
            require(file_type in (0, stat.S_IFREG) and not item.is_dir() and not (item.external_attr & 0x10)
                    and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                    f"{archive.name} entry {name} is not a supported regular file")
            require(0 < item.file_size < MAX_ASSET_BYTES, f"{name} has an invalid or oversized uncompressed size")
            members[name] = item
        require(members.keys() == expected, f"{archive.name} is missing files: {sorted(expected - members.keys())}")
        unpacked_size = sum(item.file_size for item in members.values())
        require(unpacked_size <= remaining, "Extracted assets exceed the promotion size limit")
        require_space(destination, unpacked_size, f"expanded {archive.name}")
        for name, item in members.items():
            with wrapper.open(item) as source, (destination / name).open("xb") as target:
                copy_exact(source, target, item.file_size, name)
    return unpacked_size


def verify_package_checksums(path, expected, assets):
    max_bytes = sum(64 + 2 + len(name) + 1 for name in expected)
    require(path.stat().st_size <= min(max_bytes, MAX_METADATA_BYTES),
            f"{path.name} exceeds the expected checksum manifest size")
    checked = set()
    for line in path.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match, f"{path.name} contains an invalid SHA-256 line")
        digest, name = match.groups()
        require(name in expected and name not in checked, f"{path.name} contains an unexpected or duplicate file: {name}")
        require(assets[name]["digest"] == f"sha256:{digest}", f"SHA-256 mismatch for {name} in {path.name}")
        checked.add(name)
    require(checked == expected, f"{path.name} is missing checksums for {sorted(expected - checked)}")


def asset_metadata(path):
    return {"name": path.name, "size": path.stat().st_size, "digest": f"sha256:{sha256(path)}"}


def assemble(api, artifacts, expected, workspace):
    dist = workspace / "dist"
    dist.mkdir()
    assets = {}
    native = set()
    remaining = MAX_PROMOTION_BYTES
    for wrapper, names in sorted(expected.items()):
        row = artifacts[wrapper]
        archive = workspace / f"{wrapper}.zip"
        size = row["size_in_bytes"]
        require_space(workspace, size, wrapper)
        api.download_artifact(row["id"], archive, size)
        require(archive.stat().st_size == size, f"GitHub ZIP size mismatch for {wrapper}")
        require(f"sha256:{sha256(archive)}" == row["digest"], f"GitHub ZIP digest mismatch for {wrapper}")
        require(not names.intersection(assets), f"{wrapper} duplicates a filename in another wrapper")
        remaining -= extract_wrapper(archive, dist, names, remaining)
        archive.unlink()
        assets.update((name, asset_metadata(dist / name)) for name in names)
        if wrapper.startswith("packages-"):
            manifest = f"SHA256SUMS-{wrapper.removeprefix('packages-')}"
            verify_package_checksums(dist / manifest, names - {manifest}, assets)
        else:
            native.update(names)
    require(len(assets) == 69 and len(native) == 4, "Expected 69 source files, including four native ZIPs")
    with (dist / NATIVE_SUMS).open("x", encoding="ascii", newline="\n") as sums:
        for name in sorted(native):
            digest = assets[name]["digest"].removeprefix("sha256:")
            sums.write(f"{digest}  ./{name}\n")
    assets[NATIVE_SUMS] = asset_metadata(dist / NATIVE_SUMS)
    return dist, assets


def prepare_release_assets(dist, source_assets, provenance):
    release_names = {
        name: name.replace("~", ".") if name.endswith((".deb", ".rpm")) else name for name in source_assets
    }
    require(len(set(release_names.values())) == len(source_assets), "Release filenames collide after normalization")
    assets = {}
    for source_name, name in release_names.items():
        if name != source_name:
            (dist / source_name).rename(dist / name)
        assets[name] = source_assets[source_name] | {"name": name}

    for arch in LINUX_ARCHES:
        manifest = f"SHA256SUMS-{arch}"
        path = dist / manifest
        lines = []
        for line in path.read_text(encoding="ascii").splitlines():
            digest, source_name = line.split("  ", 1)
            lines.append(f"{digest}  {release_names[source_name]}\n")
        path.write_text("".join(lines), encoding="ascii", newline="\n")
        assets[manifest] = asset_metadata(path)

    inventory = provenance | {
        "files": [
            {"source": source_assets[name], "release": assets[release_names[name]]}
            for name in sorted(source_assets.keys() - {NATIVE_SUMS})
        ],
        "generated_native_checksums": assets[NATIVE_SUMS],
    }
    contents = (json.dumps(inventory, indent=2) + "\n").encode("utf-8")
    require(len(contents) <= MAX_METADATA_BYTES, "Source artifact inventory exceeds its metadata size limit")
    path = dist / SOURCE_ARTIFACTS
    with path.open("xb") as manifest:
        manifest.write(contents)
    assets[SOURCE_ARTIFACTS] = asset_metadata(path)
    require(len(assets) == 71, "Expected 71 public release assets")
    return assets


def release_marker(candidate, source_sha):
    return (f"<!-- server-release-promotion repository={REPO} run_id={candidate.id} "
            f"attempt={candidate.attempt} source_sha={source_sha} -->")


def release_notes(candidate, ci, source_sha):
    source = f"{REPO_URL}/blob/{source_sha}"
    return f"""{release_marker(candidate, source_sha)}

This release includes the rendezvous server, relay, and command-line utilities. The server embeds the web console and API documentation. Packages are available for Linux and OpenWrt, with standalone archives for Linux, Windows, and macOS.

Debian and RPM download filenames use a period in place of the per-package version's tilde. The package bytes retain their original checksums. The release checksum manifests use the download filenames, and SOURCE_ARTIFACTS.json records the source filenames and manifest digests.

- [Source commit]({REPO_URL}/commit/{source_sha})
- [Release builds and package checks]({REPO_URL}/actions/runs/{candidate.id}/attempts/{candidate.attempt})
- [Main CI and dependency audit]({REPO_URL}/actions/runs/{ci.id}/attempts/{ci.attempt})
- [Deployment and upgrades]({source}/docs/deployment.md)
- [Security policy]({source}/SECURITY.md)
- [Companion TcDesk client releases](https://github.com/tony-cloud/rustdesk/releases)
"""


def find_release(api, tag):
    releases = [row for row in api.pages("/releases") if row.get("tag_name") == tag]
    require(len(releases) <= 1, f"More than one GitHub release uses {tag}")
    return releases[0] if releases else None


def verify_draft(release, tag, marker):
    require(release.get("tag_name") == tag and release.get("draft") is True,
            f"Release {tag} is public or does not match the requested tag")
    require(marker in (release.get("body") or "").splitlines(), f"Draft {tag} belongs to another candidate")
    require(positive_id(release.get("id")), f"Draft {tag} does not report an ID")
    return release["id"]


def verify_release_assets(api, release_id, expected):
    observed = {}
    for row in api.pages(f"/releases/{release_id}/assets"):
        name = row.get("name")
        require(name in expected and name not in observed, f"Draft contains an unexpected or duplicate asset: {name}")
        local = expected[name]
        require(row.get("state") == "uploaded" and row.get("size") == local["size"]
                and row.get("digest") == local["digest"] and positive_id(row.get("id")),
                f"Draft asset {name} does not match the candidate size and SHA-256 digest")
        observed[name] = local | {"id": row["id"]}
    return observed


def stage_draft(api, tag, source_sha, candidate, ci, dist, assets):
    marker = release_marker(candidate, source_sha)
    ref = f"tags/{tag}"
    exists = verify_ref(api, ref, source_sha, missing=True)
    release = find_release(api, tag)
    if release is None:
        if not exists:
            api.create_ref(tag, source_sha)
        verify_ref(api, ref, source_sha)
        release = api.create_draft(tag, source_sha, release_notes(candidate, ci, source_sha))
    else:
        require(exists, f"Draft {tag} exists but its tag is missing")
    release_id = verify_draft(release, tag, marker)
    release_path = f"/releases/{release_id}"
    require(verify_draft(api.request(release_path), tag, marker) == release_id, f"Draft {tag} changed before uploads")
    observed = verify_release_assets(api, release_id, assets)
    for name in sorted(assets.keys() - observed.keys()):
        api.upload_asset(release_id, dist / name, assets[name]["size"])

    verify_ref(api, ref, source_sha)
    listed = find_release(api, tag)
    if listed is not None:
        require(verify_draft(listed, tag, marker) == release_id, f"Draft {tag} changed during uploads")
    release = api.request(release_path)
    require(verify_draft(release, tag, marker) == release_id, f"Draft {tag} changed during uploads")
    observed = verify_release_assets(api, release_id, assets)
    require(observed.keys() == assets.keys(), f"Draft is missing assets: {sorted(assets.keys() - observed.keys())}")
    return release, [observed[name] for name in sorted(observed)]


def promote(api, run_id, source_sha, promoter_sha, tag, workspace):
    repo = api.request("")
    require(repo.get("full_name") == REPO and repo.get("default_branch") == DEFAULT_BRANCH
            and positive_id(repo.get("id")), f"Expected {REPO} with main as the default branch")
    repository_id = repo["id"]
    verify_ref(api, f"heads/{DEFAULT_BRANCH}", promoter_sha)
    verify_source(source_sha, promoter_sha, tag)

    release_id = workflow_id(api, RELEASE_WORKFLOW)
    candidate = verify_run(api, repository_id, run_id, source_sha, RELEASE_WORKFLOW, release_id, "workflow_dispatch")
    require(candidate.branch not in (DEFAULT_BRANCH, tag), "Candidate must come from a retained release branch")
    verify_ref(api, f"heads/{candidate.branch}", source_sha)
    verify_jobs(api, candidate, RELEASE_JOBS)
    ci = verify_main_ci(api, repository_id, source_sha)
    verify_ref(api, f"tags/{tag}", source_sha, missing=True)

    expected = wrapper_inventory(tag)
    artifacts = candidate_artifacts(api, repository_id, candidate, source_sha, expected)
    dist, source_assets = assemble(api, artifacts, expected, workspace)
    provenance = {
        "repository": REPO,
        "tag": tag,
        "source_sha": source_sha,
        "candidate": {"run_id": candidate.id, "attempt": candidate.attempt, "branch": candidate.branch},
        "artifact_wrappers": [
            {"name": name, "id": row["id"], "digest": row["digest"], "size": row["size_in_bytes"]}
            for name, row in sorted(artifacts.items())
        ],
    }
    assets = prepare_release_assets(dist, source_assets, provenance)

    current = verify_run(api, repository_id, run_id, source_sha, RELEASE_WORKFLOW, release_id, "workflow_dispatch")
    require(candidate == current, "Candidate run changed during verification")
    require(ci == verify_main_ci(api, repository_id, source_sha), "Main CI changed during verification")
    verify_ref(api, f"heads/{DEFAULT_BRANCH}", promoter_sha)
    verify_ref(api, f"heads/{candidate.branch}", source_sha)
    release, uploaded = stage_draft(api, tag, source_sha, candidate, ci, dist, assets)
    return provenance | {
        "promoter_sha": promoter_sha,
        "main_ci": {"run_id": ci.id, "attempt": ci.attempt},
        "release": {"id": release["id"], "url": release["html_url"], "draft": release["draft"]},
        "assets": uploaded,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True, type=int)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()

    try:
        require(positive_id(args.run_id) and SHA.fullmatch(args.source_sha) and TAG.fullmatch(args.tag),
                "Provide a positive run ID, full lowercase commit SHA and vX.Y.Z-tony.N tag")
        ref = f"refs/heads/{DEFAULT_BRANCH}"
        promoter_sha = os.environ.get("GITHUB_SHA", "")
        require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                and os.environ.get("GITHUB_WORKFLOW_REF") == f"{REPO}/{PROMOTER_WORKFLOW}@{ref}"
                and os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == ref
                and os.environ.get("GITHUB_SERVER_URL") == "https://github.com"
                and SHA.fullmatch(promoter_sha), f"Dispatch the promoter from main in {REPO}")
        token = os.environ.get("GH_TOKEN")
        require(token, "The workflow GITHUB_TOKEN is required")

        with tempfile.TemporaryDirectory(prefix="server-release-promotion-") as workspace:
            report = promote(GitHub(token), args.run_id, args.source_sha, promoter_sha, args.tag, Path(workspace))
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Verified draft {args.tag} at {args.source_sha} with {len(report['assets'])} assets")
        print(report["release"]["url"])
    except (PromotionError, OSError, ValueError, KeyError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(f"Promotion failed: {error}")


if __name__ == "__main__":
    main()
