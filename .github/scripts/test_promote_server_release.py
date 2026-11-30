import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from zipfile import ZipFile, ZipInfo

import promote_server_release as promotion


TAG = "v1.1.16-tony.1"
SOURCE = "a" * 40
PROMOTER = "b" * 40
REPO_ID = 42
CANDIDATE_ID = 100
CI_ID = 101
BRANCH = "tonycloud/candidate"
STARTED = "2026-11-30T05:00:00Z"
WORKFLOWS = {promotion.RELEASE_WORKFLOW: 1, promotion.CI_WORKFLOW: 2}


class FakeGitHub:
    def __init__(self, workspace):
        self.mutations = []
        self.downloads = []
        self.archive_paths = {}
        self.assets = []
        self.uploaded_metadata = {}
        self.release = None
        self.other_releases = []
        self.list_draft = True
        self.refs = {"heads/main": PROMOTER, f"heads/{BRANCH}": SOURCE}
        repo = {"id": REPO_ID, "full_name": promotion.REPO, "default_branch": "main"}
        self.responses = {"": repo}
        self.collections = {}
        for workflow, workflow_id in WORKFLOWS.items():
            self.responses[f"/actions/workflows/{Path(workflow).name}"] = {"id": workflow_id, "path": workflow}
        self.candidate = self.add_run(CANDIDATE_ID, BRANCH, promotion.RELEASE_WORKFLOW, "workflow_dispatch",
                                      promotion.RELEASE_JOBS)
        self.ci = self.add_run(CI_ID, "main", promotion.CI_WORKFLOW, "push", promotion.CI_JOBS)
        self.collections["/actions/workflows/2/runs"] = [self.ci]

        self.wrappers = []
        self.collections[f"/actions/runs/{CANDIDATE_ID}/artifacts"] = self.wrappers
        for artifact_id, (wrapper, names) in enumerate(promotion.wrapper_inventory(TAG).items(), start=1):
            archive_path = workspace / f"fixture-{artifact_id}.zip"
            self.archive_paths[artifact_id] = archive_path
            checksums = []
            with ZipFile(archive_path, "w") as archive:
                for name in sorted(names):
                    if name.startswith("SHA256SUMS-"):
                        continue
                    data = name.encode("ascii")
                    archive.writestr(name, data)
                    checksums.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
                if wrapper.startswith("packages-"):
                    archive.writestr("SHA256SUMS-" + wrapper.removeprefix("packages-"), "".join(checksums))
            self.wrappers.append({
                "id": artifact_id, "name": wrapper, "digest": f"sha256:{promotion.sha256(archive_path)}",
                "size_in_bytes": archive_path.stat().st_size,
                "expired": False, "expires_at": "9999-01-01T00:00:00Z", "created_at": STARTED,
                "workflow_run": {
                    "id": CANDIDATE_ID, "repository_id": REPO_ID, "head_repository_id": REPO_ID,
                    "head_sha": SOURCE, "head_branch": BRANCH,
                },
            })

    def add_run(self, run_id, branch, workflow, event, jobs):
        repo = self.responses[""]
        row = {
            "id": run_id, "repository": repo, "head_repository": repo, "head_sha": SOURCE,
            "workflow_id": WORKFLOWS[workflow], "path": workflow, "event": event, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "head_branch": branch,
            "created_at": STARTED, "run_started_at": STARTED,
        }
        path = f"/actions/runs/{run_id}"
        self.responses[path] = row
        self.responses[f"{path}/attempts/1"] = row.copy()
        self.collections[f"{path}/attempts/1/jobs"] = [
            {"name": name, "status": "completed", "conclusion": conclusion} for name, conclusion in jobs.items()
        ]
        return row

    def request(self, path, *, missing=False):
        if path.startswith("/releases?per_page=100&page="):
            start = (int(path.rsplit("=", 1)[1]) - 1) * 100
            releases = self.other_releases + ([self.release] if self.release and self.list_draft else [])
            return releases[start:start + 100]
        if path == "/releases/1":
            return self.release
        if path == f"/releases/tags/{TAG}":
            if self.release and self.release["draft"] is False:
                return self.release
            if missing:
                return None
            raise promotion.PromotionError(f"GitHub GET {path} returned HTTP 404")
        if path.startswith("/git/ref/"):
            ref = path.removeprefix("/git/ref/")
            if missing and ref not in self.refs:
                return None
            return {"ref": f"refs/{ref}", "object": {"type": "commit", "sha": self.refs[ref]}}
        return self.responses[path]

    def pages(self, path, collection=None, **query):
        if path == "/actions/workflows/2/runs":
            assert query == {"head_sha": SOURCE, "branch": "main", "event": "push"}
        if path == "/releases":
            return promotion.GitHub.pages(self, path)
        if path == "/releases/1/assets":
            return list(self.assets)
        return self.collections[path]

    def download_artifact(self, artifact_id, destination, size):
        assert self.archive_paths[artifact_id].stat().st_size == size
        self.downloads.append(artifact_id)
        shutil.copyfile(self.archive_paths[artifact_id], destination)

    def create_ref(self, tag, source_sha):
        self.mutations.append(("tag", tag))
        self.refs[f"tags/{tag}"] = source_sha

    def create_draft(self, tag, source_sha, notes):
        assert self.refs[f"tags/{tag}"] == source_sha and self.release is None
        self.mutations.append(("draft", tag))
        self.release = {"id": 1, "tag_name": tag, "draft": True, "body": notes, "html_url": "https://draft.example"}
        return self.release

    def upload_asset(self, release_id, path, size):
        assert release_id == 1
        self.mutations.append(("asset", path.name))
        asset = promotion.asset_metadata(path)
        assert size == asset["size"]
        self.assets.append(asset | {"state": "uploaded", "id": len(self.assets) + 1})
        if path.name.startswith("SHA256SUMS-") or path.name == promotion.SOURCE_ARTIFACTS:
            self.uploaded_metadata[path.name] = path.read_text(encoding="ascii")


class PromoteTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.api = FakeGitHub(self.workspace)
        source_check = patch.object(promotion, "verify_source")
        source_check.start()
        self.addCleanup(source_check.stop)

    def promote(self):
        with TemporaryDirectory(dir=self.workspace) as workspace:
            return promotion.promote(self.api, CANDIDATE_ID, SOURCE, PROMOTER, TAG, Path(workspace))

    def test_stages_exact_candidate_and_resumes_partial_draft(self):
        self.api.list_draft = False
        report = self.promote()
        self.assertEqual(report["source_sha"], SOURCE)
        self.assertEqual(report["candidate"], {"run_id": CANDIDATE_ID, "attempt": 1, "branch": BRANCH})
        self.assertEqual(report["main_ci"]["run_id"], CI_ID)
        self.assertTrue(report["release"]["draft"])
        self.assertEqual(len(report["artifact_wrappers"]), 9)
        public_assets = {row["name"]: row for row in report["assets"]}
        self.assertEqual(len(public_assets), 71)
        self.assertFalse(any("~" in name for name in public_assets))
        inventory = json.loads(self.api.uploaded_metadata[promotion.SOURCE_ARTIFACTS])
        self.assertEqual(inventory["candidate"], report["candidate"])
        self.assertEqual(inventory["artifact_wrappers"], report["artifact_wrappers"])
        self.assertEqual(len(inventory["files"]), 69)
        renamed = [row for row in inventory["files"] if row["source"]["name"] != row["release"]["name"]]
        self.assertEqual(len(renamed), 18)
        for row in renamed:
            self.assertEqual(row["source"]["digest"], row["release"]["digest"])
            self.assertEqual(row["source"]["size"], row["release"]["size"])
        changed = {row["source"]["name"] for row in inventory["files"]
                   if row["source"]["digest"] != row["release"]["digest"]}
        self.assertEqual(changed, {"SHA256SUMS-amd64", "SHA256SUMS-arm64", "SHA256SUMS-armv7"})
        for manifest in changed:
            for line in self.api.uploaded_metadata[manifest].splitlines():
                digest, name = line.split("  ", 1)
                self.assertEqual(public_assets[name]["digest"], f"sha256:{digest}")
        self.assertEqual(self.api.mutations[:2], [("tag", TAG), ("draft", TAG)])
        missing = self.api.assets.pop()
        self.api.mutations.clear()
        self.api.list_draft = True
        self.api.other_releases = [{"tag_name": f"v1.0.{index}"} for index in range(100)]
        self.assertEqual(self.promote(), report)
        self.assertEqual(self.api.mutations, [("asset", missing["name"])])

    def test_wrong_source_and_failed_latest_main_ci_stop_before_downloads(self):
        self.api.candidate["head_sha"] = PROMOTER
        with self.assertRaisesRegex(promotion.PromotionError, "does not use source SHA"):
            self.promote()
        self.api.candidate["head_sha"] = SOURCE
        latest = self.api.add_run(200, "main", promotion.CI_WORKFLOW, "push", promotion.CI_JOBS)
        self.api.collections["/actions/workflows/2/runs"].append(latest)
        for status, conclusion in (("in_progress", None), ("completed", "failure")):
            latest.update(status=status, conclusion=conclusion)
            with self.subTest(status=status, conclusion=conclusion):
                with self.assertRaisesRegex(promotion.PromotionError, "Run 200 has not completed successfully"):
                    self.promote()
        self.assertEqual(self.api.downloads, [])
        self.assertEqual(self.api.mutations, [])

    def test_invalid_artifact_metadata_stops_before_downloads(self):
        artifact = self.api.wrappers[0]
        for patch_values, error in (
            ({"expired": True}, "is expired"),
            ({"digest": None}, "missing its GitHub SHA-256"),
            ({"name": "packages-extra"}, "Unexpected or duplicate artifact"),
            ({"created_at": "2026-11-30T04:59:59Z"}, "predates candidate attempt"),
            ({"size_in_bytes": promotion.MAX_WRAPPER_BYTES + 1}, "invalid or oversized ZIP size"),
        ):
            with self.subTest(patch_values=patch_values), patch.dict(artifact, patch_values):
                with self.assertRaisesRegex(promotion.PromotionError, error):
                    self.promote()
        self.assertEqual(self.api.downloads, [])
        self.assertEqual(self.api.mutations, [])

    def test_rechecks_current_attempt_after_byte_verification(self):
        download = self.api.download_artifact

        def download_and_rerun(artifact_id, destination, size):
            self.api.candidate["run_attempt"] = 2
            self.api.responses[f"/actions/runs/{CANDIDATE_ID}/attempts/2"] = self.api.candidate.copy()
            download(artifact_id, destination, size)

        with patch.object(self.api, "download_artifact", side_effect=download_and_rerun):
            with self.assertRaisesRegex(promotion.PromotionError, "Candidate run changed"):
                self.promote()
        self.assertEqual(self.api.mutations, [])

    def test_mismatched_outer_digest_stops_before_draft(self):
        self.api.wrappers[0]["digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(promotion.PromotionError, "GitHub ZIP digest mismatch"):
            self.promote()
        self.assertEqual(self.api.mutations, [])

    def test_rejects_tag_collision_and_unrelated_or_public_draft(self):
        tag_ref = f"tags/{TAG}"
        self.api.refs[tag_ref] = PROMOTER
        with self.assertRaisesRegex(promotion.PromotionError, "does not point directly"):
            self.promote()
        self.api.refs[tag_ref] = SOURCE
        self.api.release = {"id": 1, "tag_name": TAG, "draft": True, "body": "Another build"}
        with self.assertRaisesRegex(promotion.PromotionError, "belongs to another candidate"):
            self.promote()
        self.api.release["draft"] = False
        with self.assertRaisesRegex(promotion.PromotionError, "is public"):
            self.promote()
        self.api.other_releases = [{"id": 2, "tag_name": TAG}]
        self.api.other_releases.extend({"tag_name": f"v1.0.{index}"} for index in range(99))
        with self.assertRaisesRegex(promotion.PromotionError, "More than one GitHub release"):
            self.promote()
        self.assertEqual(self.api.mutations, [])

    def test_rejects_wrong_release_tag_in_id_read_before_uploads(self):
        request = self.api.request

        def wrong_release(path, **query):
            result = request(path, **query)
            return result | {"tag_name": "v1.1.16-tony.2"} if path == "/releases/1" else result

        with patch.object(self.api, "request", side_effect=wrong_release), \
                self.assertRaisesRegex(promotion.PromotionError, "does not match the requested tag"):
            self.promote()
        self.assertEqual(self.api.mutations, [("tag", TAG), ("draft", TAG)])

    def test_rejects_extra_or_mismatched_draft_assets(self):
        self.promote()
        self.api.mutations.clear()
        asset = self.api.assets[0]
        for patch_values, error in (
            ({"name": "unknown.txt"}, "unexpected or duplicate asset"),
            ({"digest": "sha256:" + "0" * 64}, "does not match the candidate"),
            ({"size": 0}, "does not match the candidate"),
        ):
            with self.subTest(patch_values=patch_values), patch.dict(asset, patch_values):
                with self.assertRaisesRegex(promotion.PromotionError, error):
                    self.promote()
        self.assertEqual(self.api.mutations, [])


class GitHubTests(unittest.TestCase):
    def test_release_discovery_propagates_permission_errors(self):
        api = promotion.GitHub("test-token")
        for status in (401, 403):
            error = HTTPError(f"{promotion.API}/releases", status, "Permission denied", {}, None)
            with self.subTest(status=status), patch.object(api.opener, "open", side_effect=error), \
                    self.assertRaisesRegex(promotion.PromotionError, f"returned HTTP {status}"):
                promotion.find_release(api, TAG)


class ArchiveTests(unittest.TestCase):
    def test_rejects_unsafe_duplicate_and_nonregular_members(self):
        with TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            archive_path = workspace / "fixture.zip"
            link = ZipInfo("approved")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            for members, expected, error in (
                (["../approved"], {"approved"}, "unexpected or unsafe path"),
                (["approved", "approved"], {"approved", "other"}, "contains duplicate file"),
                ([link], {"approved"}, "not a supported regular file"),
                (["approved", "other"], {"approved"}, "invalid ZIP entry count"),
            ):
                with self.subTest(members=members):
                    with ZipFile(archive_path, "w") as archive:
                        for index, member in enumerate(members):
                            if member in members[:index]:
                                with self.assertWarns(UserWarning):
                                    archive.writestr(member, "bytes")
                            else:
                                archive.writestr(member, "bytes")
                    with self.assertRaisesRegex(promotion.PromotionError, error):
                        promotion.extract_wrapper(archive_path, workspace, expected)
            self.assertFalse((workspace / "approved").exists())


class SourceTests(unittest.TestCase):
    def test_source_uses_git_objects_and_only_allows_new_promoter_paths(self):
        with TemporaryDirectory() as temporary:
            repo = Path(temporary)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()

            def commit(message):
                git("add", ".")
                git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", message)
                return git("rev-parse", "HEAD")

            git("init", "-q")
            manifest = repo / "Cargo.toml"
            manifest.write_text('[package]\nversion = "1.1.16-tony.1"\n', encoding="ascii")
            source = commit("Source")
            path = repo / promotion.PROMOTER_WORKFLOW
            path.parent.mkdir(parents=True)
            path.write_text("promoter", encoding="ascii")
            promoter = commit("Promotion")
            manifest.write_text("dirty working tree", encoding="ascii")
            with patch.object(promotion, "git", side_effect=git):
                promotion.verify_source(source, promoter, TAG)
                with self.assertRaisesRegex(promotion.PromotionError, "does not match the source Cargo.toml"):
                    promotion.verify_source(source, promoter, "v1.1.16-tony.2")
                changed = commit("Unrelated product change")
                with self.assertRaisesRegex(promotion.PromotionError, "beyond newly added promoter files"):
                    promotion.verify_source(source, changed, TAG)


if __name__ == "__main__":
    unittest.main()
