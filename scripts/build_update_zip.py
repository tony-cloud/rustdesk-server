#!/usr/bin/env python3
"""Build and sign rustdesk-server self-update ZIP bundles locally or from CI release archives.

Each signed update bundle contains the exact top-level entries expected by `crates/self-update`:
  - hbbs (or hbbs.exe)
  - hbbr (or hbbr.exe)
  - rustdesk-utils (or rustdesk-utils.exe)
  - VERSION
  - manifest.json
  - manifest.sig

Standalone release metadata (`<zip>.manifest.json`, `<zip>.sig`, `VERSION`) is also written
alongside the ZIP so GitHub Releases and manual dev-channel uploads share one signed format.

Examples (from the repository root):
  # Build native binaries and produce a signed dev update ZIP
  python3 scripts/build_update_zip.py --out ../temp/rustdesk-update --target macos-aarch64

  # Package pre-built binaries (e.g. from cross-compilation or target/release)
  python3 scripts/build_update_zip.py --out ../temp/rustdesk-update --target linux-amd64 \\
      --bin-dir target/x86_64-unknown-linux-musl/release

  # Generate signed update ZIPs from CI release archives in dist/
  python3 scripts/build_update_zip.py --from-release-dir dist --out dist \\
      --version v1.1.16-tony.2 --key /path/to/update.key
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

TARGETS = {
    "linux-amd64": ("x86_64-unknown-linux-musl", ""),
    "linux-arm64": ("aarch64-unknown-linux-musl", ""),
    "linux-armv7": ("armv7-unknown-linux-musleabihf", ""),
    "windows-x86_64": ("x86_64-pc-windows-msvc", ".exe"),
    "windows-aarch64": ("aarch64-pc-windows-msvc", ".exe"),
    "macos-x86_64": ("x86_64-apple-darwin", ""),
    "macos-aarch64": ("aarch64-apple-darwin", ""),
}

MANAGED_BINARIES = ("hbbs", "hbbr", "rustdesk-utils")

VERSION_RE = re.compile(
    r"^v(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-tony\.(?P<tony>[1-9]\d*))?"
    r"(?:-dev\.(?P<dev>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?$"
)


def parse_cargo_version(source: Path) -> str:
    text = (source / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("Cannot find package version in Cargo.toml")
    return match.group(1)


def default_dev_version(source: Path, commit: str, now: datetime.datetime) -> str:
    raw = parse_cargo_version(source)
    candidates = [f"v{raw}" if not raw.startswith("v") else raw]
    try:
        tags = subprocess.check_output(
            ["git", "tag", "--list", "v*"], cwd=source, text=True
        ).splitlines()
        candidates.extend(tags)
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    best = None
    for value in candidates:
        m = VERSION_RE.fullmatch(value.strip())
        if not m or m.group("dev"):
            continue
        key = (
            int(m.group("major")),
            int(m.group("minor")),
            int(m.group("patch")),
            int(m.group("tony")) if m.group("tony") else 0,
        )
        if best is None or key > best:
            best = key
    if best is None:
        raise SystemExit(f"Cargo.toml version {raw!r} is not a valid base version")
    major, minor, patch, tony = best
    if tony > 0:
        return f"v{major}.{minor}.{patch}-tony.{tony + 1}-dev.{now:%Y%m%d%H%M%S}.g{commit[:12]}"
    return f"v{major}.{minor}.{patch + 1}-dev.{now:%Y%m%d%H%M%S}.g{commit[:12]}"


def normalize_and_check_version(raw: str) -> tuple[str, str]:
    version = raw.strip()
    if not version.startswith("v"):
        version = f"v{version}"
    m = VERSION_RE.fullmatch(version)
    if not m:
        raise SystemExit(f"Invalid version {raw!r}")
    channel = "dev" if m.group("dev") else "stable"
    return version, channel


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def host_target() -> str:
    system = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(
        platform.system(), ""
    )
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        arch = "amd64" if system == "linux" else "x86_64"
    elif arch in ("aarch64", "arm64"):
        arch = "aarch64" if system != "linux" else "arm64"
    elif arch == "armv7l":
        arch = "armv7"
    return f"{system}-{arch}"


def check_hbbs_version(bin_dir: Path, target: str, version: str) -> None:
    if target != host_target():
        return
    _, ext = TARGETS[target]
    hbbs = bin_dir / f"hbbs{ext}"
    try:
        result = subprocess.run(
            [str(hbbs), "--version"], check=True, capture_output=True, text=True, timeout=15
        )
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise SystemExit(f"Cannot run {hbbs} --version: {exc}") from exc
    reported = result.stdout.strip().removeprefix("hbbs ").removeprefix("v")
    if reported != version.removeprefix("v"):
        raise SystemExit(
            f"{hbbs} --version reported {result.stdout.strip()!r}, expected {version}"
        )


def ensure_signer(source: Path, explicit_signer: Path | None) -> Path:
    if explicit_signer is not None:
        if not explicit_signer.is_file():
            raise SystemExit(f"Signer binary not found: {explicit_signer}")
        return explicit_signer
    env = dict(os.environ)
    env.setdefault("SCTGDESK_SKIP_WEB_BUILD", "1")
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "-p", "server-sign"],
        cwd=source,
        env=env,
        check=True,
    )
    ext = ".exe" if os.name == "nt" else ""
    signer = source / "target" / "release" / f"server-sign{ext}"
    if not signer.is_file():
        raise SystemExit(f"Built signer not found at {signer}")
    return signer


def package_signed_bundle(
    *,
    bin_dir: Path,
    target: str,
    version: str,
    channel: str,
    signer: Path,
    key: Path,
    out_dir: Path,
) -> Path:
    _, ext = TARGETS[target]
    binaries_meta = {}
    binary_files: list[tuple[str, Path]] = []

    for base in MANAGED_BINARIES:
        name = f"{base}{ext}"
        path = bin_dir / name
        if not path.is_file():
            raise SystemExit(f"Missing binary {path} for target {target}")
        binaries_meta[name] = {
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
        }
        binary_files.append((name, path))

    manifest_obj = {
        "version": version,
        "channel": channel,
        "target": target,
        "binaries": binaries_meta,
    }
    manifest_bytes = json.dumps(
        manifest_obj, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")

    out_dir.mkdir(parents=True, exist_ok=True)
    zip_name = f"rustdesk-server-update-{target}.zip"
    zip_path = out_dir / zip_name
    manifest_out = out_dir / f"{zip_name}.manifest.json"
    sig_out = out_dir / f"{zip_name}.sig"
    version_out = out_dir / "VERSION"

    with tempfile.TemporaryDirectory(dir=out_dir) as tmp:
        work = Path(tmp)
        manifest_tmp = work / "manifest.json"
        sig_tmp = work / "manifest.sig"
        version_tmp = work / "VERSION"
        manifest_tmp.write_bytes(manifest_bytes)
        version_tmp.write_text(f"{version}\n", encoding="utf-8")

        subprocess.run(
            [
                str(signer),
                "sign",
                "--key",
                str(key),
                "--input",
                str(manifest_tmp),
                "--output",
                str(sig_tmp),
            ],
            check=True,
        )
        sig_bytes = sig_tmp.read_bytes()

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, src in binary_files:
                zf.write(src, arcname=name)
            zf.write(version_tmp, arcname="VERSION")
            zf.write(manifest_tmp, arcname="manifest.json")
            zf.write(sig_tmp, arcname="manifest.sig")

        manifest_out.write_bytes(manifest_bytes)
        sig_out.write_bytes(sig_bytes)
        version_out.write_text(f"{version}\n", encoding="utf-8")

    print(f"{zip_path}  {sha256_file(zip_path)}  {version}  {channel}  {target}")
    return zip_path


def extract_release_archive(archive: Path, dest: Path, ext: str) -> None:
    wanted = {f"{b}{ext}" for b in MANAGED_BINARIES}
    found = set()
    if archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                base = Path(member.name).name
                if base in wanted:
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    with extracted, (dest / base).open("wb") as out_f:
                        shutil.copyfileobj(extracted, out_f)
                    found.add(base)
    elif archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                base = Path(info.filename).name
                if base in wanted:
                    with zf.open(info) as src_f, (dest / base).open("wb") as out_f:
                        shutil.copyfileobj(src_f, out_f)
                    found.add(base)
    else:
        raise SystemExit(f"Unsupported archive format: {archive}")

    missing = wanted - found
    if missing:
        raise SystemExit(f"Archive {archive} is missing binaries: {sorted(missing)}")


def discover_release_archives(release_dir: Path, version: str) -> list[tuple[str, Path]]:
    bare = version.removeprefix("v")
    candidates = [
        ("linux-amd64", release_dir / f"rustdesk-server-v{bare}-linux-amd64.tar.gz"),
        ("linux-arm64", release_dir / f"rustdesk-server-v{bare}-linux-arm64.tar.gz"),
        ("linux-armv7", release_dir / f"rustdesk-server-v{bare}-linux-armv7.tar.gz"),
        ("windows-x86_64", release_dir / f"rustdesk-server-{bare}-windows-x86_64.zip"),
        ("windows-aarch64", release_dir / f"rustdesk-server-{bare}-windows-aarch64.zip"),
        ("macos-x86_64", release_dir / f"rustdesk-server-{bare}-macos-x86_64.zip"),
        ("macos-aarch64", release_dir / f"rustdesk-server-{bare}-macos-aarch64.zip"),
    ]
    return [(target, path) for target, path in candidates if path.is_file()]


def main() -> None:
    source = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument(
        "--target",
        action="append",
        choices=sorted(TARGETS),
        help="target platform (repeatable; ignored with --from-release-dir)",
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        help="use pre-built binaries from this directory instead of running cargo build",
    )
    parser.add_argument(
        "--from-release-dir",
        type=Path,
        help="build signed update ZIPs from CI release archives in this directory",
    )
    parser.add_argument(
        "--key",
        type=Path,
        default=source / "signing" / "update.key",
        help="path to base64 Ed25519 signing seed (default: signing/update.key)",
    )
    parser.add_argument(
        "--signer",
        type=Path,
        help="optional pre-built server-sign executable path",
    )
    parser.add_argument(
        "--version",
        help="explicit version (vX.Y.Z[-tony.N][-dev...]); defaults to next dev version",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="allow local builds with uncommitted git changes",
    )
    args = parser.parse_args()

    if not args.key.is_file():
        raise SystemExit(f"Signing key file not found: {args.key}")

    out = args.out.resolve()
    if args.from_release_dir is None:
        if out == source or source in out.parents:
            raise SystemExit("--out must be outside the repository tree for local builds")
        if (
            not args.allow_dirty
            and subprocess.check_output(
                ["git", "status", "--porcelain", "--untracked-files=no"],
                cwd=source,
                text=True,
            ).strip()
        ):
            raise SystemExit(
                "Repository has uncommitted changes; commit first or pass --allow-dirty"
            )

    if args.version:
        version, channel = normalize_and_check_version(args.version)
    else:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=source, text=True
        ).strip()
        now = datetime.datetime.now(datetime.timezone.utc)
        version, channel = normalize_and_check_version(
            default_dev_version(source, commit, now)
        )

    signer = ensure_signer(source, args.signer)

    if args.from_release_dir is not None:
        archives = discover_release_archives(args.from_release_dir.resolve(), version)
        if not archives:
            raise SystemExit(
                f"No release archives matching {version} found in {args.from_release_dir}"
            )
        for target, archive in archives:
            _, ext = TARGETS[target]
            with tempfile.TemporaryDirectory() as tmp:
                bin_dir = Path(tmp)
                extract_release_archive(archive, bin_dir, ext)
                package_signed_bundle(
                    bin_dir=bin_dir,
                    target=target,
                    version=version,
                    channel=channel,
                    signer=signer,
                    key=args.key,
                    out_dir=out,
                )
        return

    targets = args.target or ["linux-amd64"]
    if args.bin_dir is not None and len(targets) != 1:
        raise SystemExit("--bin-dir can only be combined with a single --target")

    for target in targets:
        rust_target, _ = TARGETS[target]
        if args.bin_dir is not None:
            bin_dir = args.bin_dir.resolve()
        else:
            env = dict(os.environ)
            env.setdefault("DATABASE_URL", f"sqlite://{source / 'db_v2.sqlite3'}")
            env["SERVER_UPDATE_BUILD_VERSION"] = version.removeprefix("v")
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--locked",
                    "--bins",
                    "--features",
                    "transport-v1",
                    "--target",
                    rust_target,
                ],
                cwd=source,
                env=env,
                check=True,
            )
            bin_dir = source / "target" / rust_target / "release"
        check_hbbs_version(bin_dir, target, version)
        package_signed_bundle(
            bin_dir=bin_dir,
            target=target,
            version=version,
            channel=channel,
            signer=signer,
            key=args.key,
            out_dir=out,
        )


if __name__ == "__main__":
    main()
