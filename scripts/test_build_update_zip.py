from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_update_zip


class BuildUpdateZipTests(unittest.TestCase):
    def test_version_normalization_and_channel(self):
        self.assertEqual(
            build_update_zip.normalize_and_check_version("1.1.16-tony.2"),
            ("v1.1.16-tony.2", "stable"),
        )
        self.assertEqual(
            build_update_zip.normalize_and_check_version(
                "v1.1.16-tony.2-dev.20261207120000.gabcdef123456"
            ),
            ("v1.1.16-tony.2-dev.20261207120000.gabcdef123456", "dev"),
        )
        with self.assertRaises(SystemExit):
            build_update_zip.normalize_and_check_version("v1.1.16-alpha.1")

    def test_local_package_probes_hbbs_and_overrides_source_build_version(self):
        version = "v1.1.16-tony.2-dev.20261207120000.gabcdef123456"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "unused-seed"
            key.touch()
            args = [
                "build_update_zip.py", "--out", str(root / "out"), "--key", str(key),
                "--allow-dirty", "--version", version, "--target", "linux-amd64",
            ]
            for prebuilt in (False, True):
                with (
                    self.subTest(prebuilt=prebuilt),
                    patch("sys.argv", args + (["--bin-dir", tmp] if prebuilt else [])),
                    patch.object(build_update_zip, "host_target", return_value="linux-amd64"),
                    patch.object(build_update_zip, "ensure_signer", return_value=root / "signer"),
                    patch.object(build_update_zip, "package_signed_bundle") as package,
                    patch.object(build_update_zip.subprocess, "run") as run,
                ):
                    run.return_value = subprocess.CompletedProcess(
                        [], 0, stdout=f"hbbs {version.removeprefix('v')}\n"
                    )
                    build_update_zip.main()
                    package.assert_called_once()
                    binary_dir = package.call_args.kwargs["bin_dir"]
                    self.assertEqual(run.call_args.args[0], [str(binary_dir / "hbbs"), "--version"])
                    if prebuilt:
                        self.assertEqual(binary_dir, root.resolve())
                        run.assert_called_once()
                    else:
                        self.assertEqual(run.call_count, 2)
                        build_command = run.call_args_list[0].args[0]
                        self.assertIn("--features", build_command)
                        features = build_command[build_command.index("--features") + 1].split(",")
                        self.assertIn("transport-v1", features)
                        build_env = run.call_args_list[0].kwargs["env"]
                        self.assertEqual(build_env["SERVER_UPDATE_BUILD_VERSION"], version[1:])

    def test_hbbs_version_probe_rejects_mismatch_and_skips_cross_target(self):
        with (
            patch.object(build_update_zip, "host_target", return_value="linux-amd64"),
            patch.object(build_update_zip.subprocess, "run") as run,
        ):
            build_update_zip.check_hbbs_version(Path("/binaries"), "windows-x86_64", "v1.1.16")
            run.assert_not_called()
            run.return_value = subprocess.CompletedProcess([], 0, stdout="hbbs 1.1.15\n")
            with self.assertRaisesRegex(SystemExit, r"reported 'hbbs 1\.1\.15', expected v1\.1\.16"):
                build_update_zip.check_hbbs_version(Path("/binaries"), "linux-amd64", "v1.1.16")

    def test_extract_release_archives_tar_and_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tar_path = root / "rustdesk-server-v1.1.16-tony.2-linux-amd64.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                for name in ("hbbs", "hbbr", "rustdesk-utils", "LICENSE"):
                    src = root / f"src-{name}"
                    src.write_bytes(f"data-{name}".encode())
                    tf.add(src, arcname=name)

            dest = root / "linux-out"
            dest.mkdir()
            build_update_zip.extract_release_archive(tar_path, dest, "")
            self.assertEqual((dest / "hbbs").read_bytes(), b"data-hbbs")
            self.assertEqual((dest / "hbbr").read_bytes(), b"data-hbbr")
            self.assertEqual((dest / "rustdesk-utils").read_bytes(), b"data-rustdesk-utils")

            zip_path = root / "rustdesk-server-1.1.16-tony.2-windows-x86_64.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                for name in ("hbbs.exe", "hbbr.exe", "rustdesk-utils.exe", "LICENSE"):
                    zf.writestr(f"rustdesk-server-1.1.16-tony.2-windows-x86_64/{name}", f"win-{name}")

            win_dest = root / "win-out"
            win_dest.mkdir()
            build_update_zip.extract_release_archive(zip_path, win_dest, ".exe")
            self.assertEqual((win_dest / "hbbs.exe").read_bytes(), b"win-hbbs.exe")
            self.assertEqual((win_dest / "hbbr.exe").read_bytes(), b"win-hbbr.exe")
            self.assertEqual(
                (win_dest / "rustdesk-utils.exe").read_bytes(),
                b"win-rustdesk-utils.exe",
            )


if __name__ == "__main__":
    unittest.main()
