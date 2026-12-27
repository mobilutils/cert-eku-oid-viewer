#!/usr/bin/env python3
"""Unit tests for scripts/play_release.py."""

from __future__ import annotations

import copy
import hashlib
import io
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

# Ensure `scripts/` is importable whether tests are run from repo root or `scripts/`.
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _install_google_stubs_if_missing() -> None:
    """Allow running unit tests even on a bare local Python without pip packages.
    In CI, scripts/requirements.txt is installed first so real googleapiclient is used.
    """
    try:
        import google.auth  # noqa: F401
        import googleapiclient.errors  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    google_mod = sys.modules.setdefault("google", types.ModuleType("google"))
    auth_mod = types.ModuleType("google.auth")
    auth_mod.default = lambda scopes=None: (object(), "stub-project")  # type: ignore[attr-defined]
    google_mod.auth = auth_mod  # type: ignore[attr-defined]
    sys.modules["google.auth"] = auth_mod

    gapi_mod = types.ModuleType("googleapiclient")
    disc_mod = types.ModuleType("googleapiclient.discovery")
    disc_mod.build = lambda *args, **kwargs: None  # type: ignore[attr-defined]

    err_mod = types.ModuleType("googleapiclient.errors")

    class StubHttpError(Exception):
        def __init__(self, resp: Any, content: bytes, uri: str = "") -> None:
            super().__init__(f"<HttpError {getattr(resp, 'status', '?')}>")
            self.resp = resp
            self.content = content
            self.uri = uri

    err_mod.HttpError = StubHttpError  # type: ignore[attr-defined]

    http_mod = types.ModuleType("googleapiclient.http")

    class StubMediaFileUpload:
        def __init__(self, filename: str, mimetype: str | None = None, resumable: bool = False):
            self.filename = filename
            self.mimetype = mimetype
            self.resumable = resumable

    class StubMediaIoBaseDownload:
        def __init__(self, fd: Any, request: Any) -> None:
            self._fd = fd
            self._request = request
            self._done = False

        def next_chunk(self) -> tuple[None, bool]:
            payload = getattr(self._request, "payload", b"")
            self._fd.write(payload)
            self._done = True
            return None, True

    http_mod.MediaFileUpload = StubMediaFileUpload  # type: ignore[attr-defined]
    http_mod.MediaIoBaseDownload = StubMediaIoBaseDownload  # type: ignore[attr-defined]

    sys.modules["googleapiclient"] = gapi_mod
    sys.modules["googleapiclient.discovery"] = disc_mod
    sys.modules["googleapiclient.errors"] = err_mod
    sys.modules["googleapiclient.http"] = http_mod


_install_google_stubs_if_missing()

import play_release  # noqa: E402
from googleapiclient.errors import HttpError  # noqa: E402


class _FakeResp:
    def __init__(self, status: int) -> None:
        self.status = status
        self.reason = f"HTTP {status}"


def _make_http_error(status: int, message: str) -> HttpError:
    return HttpError(_FakeResp(status), message.encode("utf-8"))


class _Exec:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def execute(self) -> Any:
        return self._fn()


class _DownloadRequest:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload


class FakePlayService:
    """Controllable fake for Google Play Android Publisher v3 API."""

    def __init__(
        self,
        *,
        existing_bundles: list[dict[str, Any]] | None = None,
        existing_tracks: list[dict[str, Any]] | None = None,
        listing_locales: list[str] | None = None,
        listings_error: Exception | None = None,
        uploaded_version_code: int = 28,
        track_get_error: Exception | None = None,
        validate_errors: list[Exception | None] | None = None,
        commit_errors: list[Exception | None] | None = None,
        retain_bundle_on_failed_commit: bool = True,
        generated_apk_responses: list[Any] | None = None,
        apk_bytes: bytes = b"PK\x03\x04fake-play-signed-universal-apk",
    ) -> None:
        self.bundles_library: list[dict[str, Any]] = copy.deepcopy(existing_bundles or [])
        self.tracks_state: list[dict[str, Any]] = copy.deepcopy(existing_tracks or [])
        self.listing_locales: list[str] | None = (
            list(listing_locales) if listing_locales is not None else None
        )
        self.listings_error = listings_error
        self.uploaded_version_code = uploaded_version_code
        self.track_get_error = track_get_error
        self.validate_errors: list[Exception | None] = list(validate_errors or [])
        self.commit_errors: list[Exception | None] = list(commit_errors or [])
        self.retain_bundle_on_failed_commit = retain_bundle_on_failed_commit
        self.generated_apk_responses: list[Any] = list(
            generated_apk_responses
            if generated_apk_responses is not None
            else [{"generatedApks": [{"generatedUniversalApk": {"downloadId": "dl-28"}}]}]
        )
        self.apk_bytes = apk_bytes

        self._next_edit_num = 1
        self.created_edits: list[str] = []
        self.deleted_edits: list[str] = []
        self.committed_edits: list[str] = []
        self.validated_edits: list[str] = []
        self.bundle_uploads: list[tuple[str, str]] = []
        self.mapping_uploads: list[tuple[str, int, str]] = []
        self.track_gets: list[tuple[str, str]] = []
        self.track_updates: list[tuple[str, str, dict[str, Any]]] = []
        self._pending_edit_bundles: dict[str, list[dict[str, Any]]] = {}
        self._pending_edit_tracks: dict[str, dict[str, dict[str, Any]]] = {}
        self._closed_edits: set[str] = set()
        self.edits_called = False

    def _assert_edit_open(self, edit_id: str) -> None:
        if edit_id in self._closed_edits:
            raise _make_http_error(400, f"Edit {edit_id} is closed or invalid.")

    def edits(self) -> Any:
        self.edits_called = True
        parent = self

        class EditsResource:
            def insert(self, packageName: str, body: dict[str, Any]) -> _Exec:
                def _run() -> dict[str, str]:
                    edit_id = f"edit-{parent._next_edit_num}"
                    parent._next_edit_num += 1
                    parent.created_edits.append(edit_id)
                    parent._pending_edit_bundles[edit_id] = []
                    parent._pending_edit_tracks[edit_id] = {}
                    return {"id": edit_id}

                return _Exec(_run)

            def delete(self, packageName: str, editId: str) -> _Exec:
                def _run() -> dict[str, Any]:
                    parent.deleted_edits.append(editId)
                    parent._closed_edits.add(editId)
                    parent._pending_edit_tracks.pop(editId, None)
                    if not parent.retain_bundle_on_failed_commit:
                        parent._pending_edit_bundles.pop(editId, None)
                    return {}

                return _Exec(_run)

            def validate(self, packageName: str, editId: str) -> _Exec:
                def _run() -> dict[str, str]:
                    parent._assert_edit_open(editId)
                    parent.validated_edits.append(editId)
                    if parent.validate_errors:
                        err = parent.validate_errors.pop(0)
                        if err is not None:
                            raise err
                    return {"id": editId}

                return _Exec(_run)

            def commit(self, packageName: str, editId: str) -> _Exec:
                def _run() -> dict[str, str]:
                    parent._assert_edit_open(editId)
                    if parent.commit_errors:
                        err = parent.commit_errors.pop(0)
                        if err is not None:
                            # Simulate Play API closing/tainting editId on failed commit
                            parent._closed_edits.add(editId)
                            parent._pending_edit_tracks.pop(editId, None)
                            if parent.retain_bundle_on_failed_commit:
                                parent.bundles_library.extend(
                                    parent._pending_edit_bundles.pop(editId, [])
                                )
                            else:
                                parent._pending_edit_bundles.pop(editId, None)
                            raise err
                    parent.committed_edits.append(editId)
                    parent._closed_edits.add(editId)
                    parent.bundles_library.extend(parent._pending_edit_bundles.pop(editId, []))
                    pending_tracks = parent._pending_edit_tracks.pop(editId, {})
                    for track_name, track_obj in pending_tracks.items():
                        replaced = False
                        for idx, existing_track in enumerate(parent.tracks_state):
                            if existing_track.get("track") == track_name:
                                parent.tracks_state[idx] = copy.deepcopy(track_obj)
                                replaced = True
                                break
                        if not replaced:
                            parent.tracks_state.append(copy.deepcopy(track_obj))
                    return {"id": editId}

                return _Exec(_run)

            def bundles(self) -> Any:
                class BundlesResource:
                    def list(self, packageName: str, editId: str) -> _Exec:
                        def _run() -> dict[str, Any]:
                            parent._assert_edit_open(editId)
                            combined = list(parent.bundles_library) + list(
                                parent._pending_edit_bundles.get(editId, [])
                            )
                            return {"bundles": combined}

                        return _Exec(_run)

                    def upload(self, packageName: str, editId: str, media_body: Any) -> _Exec:
                        def _run() -> dict[str, Any]:
                            parent._assert_edit_open(editId)
                            vc = parent.uploaded_version_code
                            for existing in parent.bundles_library:
                                if int(existing["versionCode"]) == vc:
                                    raise _make_http_error(
                                        403,
                                        f"Version code {vc} has already been used.",
                                    )
                            filename = getattr(media_body, "filename", "")
                            sha256 = (
                                hashlib.sha256(Path(filename).read_bytes()).hexdigest()
                                if filename and Path(filename).is_file()
                                else "deadbeef"
                            )
                            parent.bundle_uploads.append((editId, filename))
                            bundle_obj = {"versionCode": vc, "sha256": sha256}
                            parent._pending_edit_bundles.setdefault(editId, []).append(bundle_obj)
                            return bundle_obj

                        return _Exec(_run)

                return BundlesResource()

            def deobfuscationfiles(self) -> Any:
                class DeobfResource:
                    def upload(
                        self,
                        packageName: str,
                        editId: str,
                        apkVersionCode: int,
                        deobfuscationFileType: str,
                        media_body: Any,
                    ) -> _Exec:
                        def _run() -> dict[str, Any]:
                            parent._assert_edit_open(editId)
                            parent.mapping_uploads.append(
                                (editId, apkVersionCode, deobfuscationFileType)
                            )
                            return {"deobfuscationFile": {"symbolType": deobfuscationFileType}}

                        return _Exec(_run)

                return DeobfResource()

            def listings(self) -> Any:
                class ListingsResource:
                    def list(self, packageName: str, editId: str) -> _Exec:
                        def _run() -> dict[str, Any]:
                            parent._assert_edit_open(editId)
                            if parent.listings_error is not None:
                                raise parent.listings_error
                            if parent.listing_locales is None:
                                return {"listings": []}
                            return {
                                "listings": [
                                    {"language": loc, "title": "Cert Viewer"}
                                    for loc in parent.listing_locales
                                ]
                            }

                        return _Exec(_run)

                return ListingsResource()

            def tracks(self) -> Any:
                class TracksResource:
                    def get(self, packageName: str, editId: str, track: str) -> _Exec:
                        def _run() -> dict[str, Any]:
                            parent._assert_edit_open(editId)
                            parent.track_gets.append((editId, track))
                            if parent.track_get_error is not None:
                                raise parent.track_get_error
                            pending = parent._pending_edit_tracks.get(editId, {})
                            if track in pending:
                                return copy.deepcopy(pending[track])
                            for track_obj in parent.tracks_state:
                                if track_obj.get("track") == track:
                                    return copy.deepcopy(track_obj)
                            raise _make_http_error(404, f"Track '{track}' not found.")

                        return _Exec(_run)

                    def list(self, packageName: str, editId: str) -> _Exec:
                        def _run() -> dict[str, Any]:
                            parent._assert_edit_open(editId)
                            pending = parent._pending_edit_tracks.get(editId, {})
                            merged: list[dict[str, Any]] = []
                            seen: set[str] = set()
                            for track_obj in parent.tracks_state:
                                t_name = str(track_obj.get("track") or "")
                                if t_name in pending:
                                    merged.append(copy.deepcopy(pending[t_name]))
                                else:
                                    merged.append(copy.deepcopy(track_obj))
                                seen.add(t_name)
                            for t_name, track_obj in pending.items():
                                if t_name not in seen:
                                    merged.append(copy.deepcopy(track_obj))
                            return {"tracks": merged}

                        return _Exec(_run)

                    def update(
                        self,
                        packageName: str,
                        editId: str,
                        track: str,
                        body: dict[str, Any],
                    ) -> _Exec:
                        def _run() -> dict[str, Any]:
                            parent._assert_edit_open(editId)
                            stored = {"track": track, **copy.deepcopy(body)}
                            parent._pending_edit_tracks.setdefault(editId, {})[track] = stored
                            parent.track_updates.append((editId, track, copy.deepcopy(body)))
                            return copy.deepcopy(stored)

                        return _Exec(_run)

                return TracksResource()

        return EditsResource()

    def generatedapks(self) -> Any:
        parent = self

        class GeneratedApksResource:
            def list(self, packageName: str, versionCode: int) -> _Exec:
                def _run() -> dict[str, Any]:
                    if not parent.generated_apk_responses:
                        return {"generatedApks": []}
                    item = parent.generated_apk_responses.pop(0)
                    if isinstance(item, Exception):
                        raise item
                    return item

                return _Exec(_run)

            def download_media(
                self, packageName: str, versionCode: int, downloadId: str
            ) -> _DownloadRequest:
                return _DownloadRequest(parent.apk_bytes)

        return GeneratedApksResource()


class PlayReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_dir.name)
        self.aab_path = self.tmp / "app-release.aab"
        self.aab_bytes = b"fake-aab-binary-v1.27-vc28"
        self.aab_sha256 = hashlib.sha256(self.aab_bytes).hexdigest()
        self.aab_path.write_bytes(self.aab_bytes)

        self.mapping_path = self.tmp / "mapping.txt"
        self.mapping_path.write_text("some.Class -> a.a:\n", encoding="utf-8")

        self.output_apk = self.tmp / "out" / "universal.apk"
        self.summary_path = self.tmp / "step_summary.md"
        self.github_output_path = self.tmp / "github_output.txt"

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "GITHUB_STEP_SUMMARY": str(self.summary_path),
                "GITHUB_OUTPUT": str(self.github_output_path),
            },
            clear=False,
        )
        self.env_patch.start()

        # Patch MediaIoBaseDownload so download works identically with real or stub googleapiclient.
        def _fake_downloader(fh: Any, request: _DownloadRequest) -> Any:
            class _Downloader:
                def next_chunk(self_inner) -> tuple[None, bool]:
                    fh.write(request.payload)
                    return None, True

            return _Downloader()

        self.download_patch = mock.patch.object(
            play_release, "MediaIoBaseDownload", side_effect=_fake_downloader
        )
        self.download_patch.start()
        self.sleep_patch = mock.patch.object(play_release.time, "sleep", return_value=None)
        self.sleep_patch.start()

    def tearDown(self) -> None:
        self.sleep_patch.stop()
        self.download_patch.stop()
        self.env_patch.stop()
        self.tmp_dir.cleanup()

    def test_happy_path_upload_validate_commit_and_download(self) -> None:
        service = FakePlayService(
            generated_apk_responses=[
                {"generatedApks": []},
                _make_http_error(404, "Not ready yet"),
                {"generatedApks": [{"generatedUniversalApk": {"downloadId": "dl-28"}}]},
            ]
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "production",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(len(service.bundle_uploads), 1)
        self.assertEqual(len(service.mapping_uploads), 1)
        self.assertEqual(service.validated_edits, ["edit-1"])
        self.assertEqual(service.committed_edits, ["edit-1"])
        self.assertEqual(service.deleted_edits, [])
        self.assertTrue(self.output_apk.is_file())
        self.assertEqual(self.output_apk.read_bytes(), service.apk_bytes)
        self.assertIn("applied_status=completed", self.github_output_path.read_text())

    def test_download_only_and_skip_upload_modes_skip_edits(self) -> None:
        for flag in ("--download-only", "--skip-upload"):
            with self.subTest(flag=flag):
                if self.output_apk.exists():
                    self.output_apk.unlink()
                service = FakePlayService()
                with mock.patch.object(play_release, "_build_service", return_value=service):
                    rc = play_release.main(
                        [
                            flag,
                            "--expected-version-code",
                            "28",
                            "--output-apk",
                            str(self.output_apk),
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertFalse(service.edits_called)
                self.assertTrue(self.output_apk.is_file())
                self.assertIn("applied_status=download_only", self.github_output_path.read_text())

    def test_auto_recovery_skips_upload_when_same_release_already_committed(self) -> None:
        # Simulate rebuilt AAB (different SHA-256) for the SAME release name on target track.
        service = FakePlayService(
            existing_bundles=[{"versionCode": 28, "sha256": "different-sha256-from-earlier-build"}],
            existing_tracks=[
                {
                    "track": "production",
                    "releases": [
                        {"name": "v1.27", "versionCodes": ["28"], "status": "completed"}
                    ],
                }
            ],
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "production",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(service.bundle_uploads, [])
        self.assertEqual(service.mapping_uploads, [])
        self.assertEqual(service.committed_edits, [])
        self.assertEqual(service.deleted_edits, ["edit-1"])
        self.assertTrue(self.output_apk.is_file())
        self.assertIn("Already Committed", self.summary_path.read_text())

    def test_forgotten_version_code_bump_fails_loudly_without_downloading_stale_apk(self) -> None:
        # Existing Play release is v1.27 (vc=28), new tag is v1.28 with different AAB but still vc=28.
        service = FakePlayService(
            existing_bundles=[{"versionCode": 28, "sha256": "old-v1-27-aab-sha256"}],
            existing_tracks=[
                {
                    "track": "production",
                    "releases": [
                        {"name": "v1.27", "versionCodes": ["28"], "status": "completed"}
                    ],
                }
            ],
        )
        stderr = io.StringIO()
        with (
            mock.patch.object(play_release, "_build_service", return_value=service),
            mock.patch("sys.stderr", stderr),
        ):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.28",
                    "--track",
                    "production",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 1)
        self.assertFalse(self.output_apk.exists())
        self.assertEqual(service.committed_edits, [])
        self.assertEqual(service.deleted_edits, ["edit-1"])
        self.assertIn("already exists on Google Play", stderr.getvalue())
        self.assertIn("Increment versionCode", stderr.getvalue())
        # Must NOT emit post-commit recovery guidance when commit did not happen.
        self.assertNotIn("IS ALREADY\nCOMMITTED", stderr.getvalue())

    def test_promoting_existing_release_to_new_track_reuses_bundle_without_reupload(self) -> None:
        service = FakePlayService(
            existing_bundles=[{"versionCode": 28, "sha256": "earlier-internal-build-sha"}],
            existing_tracks=[
                {
                    "track": "internal",
                    "releases": [
                        {"name": "v1.27", "versionCodes": ["28"], "status": "completed"}
                    ],
                }
            ],
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "production",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(service.bundle_uploads, [])
        self.assertEqual(len(service.mapping_uploads), 1)
        self.assertEqual(service.committed_edits, ["edit-1"])
        self.assertTrue(self.output_apk.is_file())

    def test_draft_app_fallback_caught_during_validate_updates_same_open_edit(self) -> None:
        draft_err = _make_http_error(
            400, "Only releases with status draft may be created on draft app."
        )
        service = FakePlayService(validate_errors=[draft_err, None])
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(service.created_edits, ["edit-1"])
        self.assertEqual(service.committed_edits, ["edit-1"])
        self.assertEqual(len(service.track_updates), 2)
        self.assertEqual(service.track_updates[0][2]["releases"][0]["status"], "completed")
        self.assertEqual(service.track_updates[1][2]["releases"][0]["status"], "draft")
        self.assertIn("applied_status=draft", self.github_output_path.read_text())

    def test_draft_app_fallback_on_commit_uses_fresh_edit_with_retained_bundle(self) -> None:
        draft_err = _make_http_error(
            400, "Only releases with status draft may be created on draft app."
        )
        service = FakePlayService(
            commit_errors=[draft_err, None],
            retain_bundle_on_failed_commit=True,
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        # First edit was discarded after failed commit; fresh edit-2 was used and committed.
        self.assertEqual(service.created_edits, ["edit-1", "edit-2"])
        self.assertEqual(service.deleted_edits, ["edit-1"])
        self.assertEqual(service.committed_edits, ["edit-2"])
        # Because bundle was retained in Play's library, edit-2 skipped duplicate bundle upload.
        self.assertEqual(len(service.bundle_uploads), 1)
        self.assertEqual(service.track_updates[-1][0], "edit-2")
        self.assertEqual(service.track_updates[-1][2]["releases"][0]["status"], "draft")

    def test_draft_app_fallback_on_commit_reuploads_bundle_if_rolled_back(self) -> None:
        draft_err = _make_http_error(
            400, "Only releases with status draft may be created on draft app."
        )
        service = FakePlayService(
            commit_errors=[draft_err, None],
            retain_bundle_on_failed_commit=False,
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(service.created_edits, ["edit-1", "edit-2"])
        self.assertEqual(service.committed_edits, ["edit-2"])
        self.assertEqual(len(service.bundle_uploads), 2)

    def test_timeout_after_commit_prints_actionable_recovery_guidance(self) -> None:
        service = FakePlayService(generated_apk_responses=[])
        monotonic_values = iter([0.0, 10.0])
        stderr = io.StringIO()
        with (
            mock.patch.object(play_release, "_build_service", return_value=service),
            mock.patch.object(play_release.time, "monotonic", side_effect=lambda: next(monotonic_values)),
            mock.patch("sys.stderr", stderr),
        ):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "production",
                    "--poll-timeout",
                    "5",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 1)
        self.assertEqual(service.committed_edits, ["edit-1"])
        err_out = stderr.getvalue()
        self.assertIn("RECOVERY GUIDANCE", err_out)
        self.assertIn("Do NOT bump versionCode", err_out)
        self.assertIn("download_only=true", err_out)
        self.assertIn("--download-only", err_out)
        summary_out = self.summary_path.read_text()
        self.assertIn("Action Required: Universal APK Download Failed After Play Commit", summary_out)
        self.assertIn("download_only=true", summary_out)

    def test_version_code_mismatch_deletes_uncommitted_edit_without_recovery_banner(self) -> None:
        service = FakePlayService(uploaded_version_code=99)
        stderr = io.StringIO()
        with (
            mock.patch.object(play_release, "_build_service", return_value=service),
            mock.patch("sys.stderr", stderr),
        ):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 1)
        self.assertEqual(service.committed_edits, [])
        self.assertEqual(service.deleted_edits, ["edit-1"])
        self.assertNotIn("RECOVERY GUIDANCE", stderr.getvalue())

    def test_draft_release_preserves_existing_active_staged_and_unrelated_draft_entries(
        self,
    ) -> None:
        existing_completed = {
            "name": "v1.25",
            "versionCodes": ["26"],
            "status": "completed",
            "releaseNotes": [{"language": "en-US", "text": "Stable release"}],
        }
        existing_staged = {
            "name": "v1.26",
            "versionCodes": ["27"],
            "status": "inProgress",
            "userFraction": 0.25,
        }
        stale_same_name_draft = {
            "name": "v1.27",
            "versionCodes": ["25"],
            "status": "draft",
        }
        service = FakePlayService(
            existing_tracks=[
                {
                    "track": "production",
                    "releases": [existing_completed, existing_staged, stale_same_name_draft],
                }
            ]
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "production",
                    "--release-status",
                    "draft",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(service.track_gets, [("edit-1", "production")])
        self.assertEqual(len(service.track_updates), 1)
        updated_releases = service.track_updates[0][2]["releases"]
        self.assertEqual(
            updated_releases,
            [
                existing_completed,
                existing_staged,
                {"name": "v1.27", "versionCodes": ["28"], "status": "draft"},
            ],
        )
        self.assertIn("Preserved existing track entries:** `2`", self.summary_path.read_text())

    def test_completed_release_drops_superseded_entries_and_preserves_higher_draft(self) -> None:
        higher_draft = {
            "name": "v2.0-preview",
            "versionCodes": ["35"],
            "status": "draft",
            "releaseNotes": [{"language": "en-US", "text": "Preview"}],
        }
        service = FakePlayService(
            existing_tracks=[
                {
                    "track": "production",
                    "releases": [
                        {"name": "v1.25", "versionCodes": ["26"], "status": "completed"},
                        {"name": "v1.26-draft", "versionCodes": ["27"], "status": "draft"},
                        higher_draft,
                    ],
                }
            ]
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "production",
                    "--release-status",
                    "completed",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(len(service.track_updates), 1)
        self.assertEqual(
            service.track_updates[0][2]["releases"],
            [
                {"name": "v1.27", "versionCodes": ["28"], "status": "completed"},
                higher_draft,
            ],
        )
        self.assertIn("Preserved existing track entries:** `1`", self.summary_path.read_text())

    def test_completed_release_blocks_in_progress_or_halted_track_without_override(self) -> None:
        for blocking_status in ("inProgress", "halted"):
            with self.subTest(blocking_status=blocking_status):
                blocking_release: dict[str, Any] = {
                    "name": "v1.26",
                    "versionCodes": ["27"],
                    "status": blocking_status,
                }
                if blocking_status == "inProgress":
                    blocking_release["userFraction"] = 0.1
                service = FakePlayService(
                    existing_tracks=[
                        {
                            "track": "production",
                            "releases": [
                                {"name": "v1.25", "versionCodes": ["26"], "status": "completed"},
                                blocking_release,
                            ],
                        }
                    ]
                )
                stderr = io.StringIO()
                with (
                    mock.patch.object(play_release, "_build_service", return_value=service),
                    mock.patch("sys.stderr", stderr),
                ):
                    rc = play_release.main(
                        [
                            "--aab",
                            str(self.aab_path),
                            "--mapping",
                            str(self.mapping_path),
                            "--expected-version-code",
                            "28",
                            "--release-name",
                            "v1.27",
                            "--track",
                            "production",
                            "--output-apk",
                            str(self.output_apk),
                        ]
                    )

                self.assertEqual(rc, 1)
                self.assertEqual(service.bundle_uploads, [])
                self.assertEqual(service.mapping_uploads, [])
                self.assertEqual(service.track_updates, [])
                self.assertEqual(service.committed_edits, [])
                self.assertEqual(service.deleted_edits, ["edit-1"])
                err_text = stderr.getvalue()
                self.assertIn("--allow-replace-staged", err_text)
                self.assertIn("allow_replace_staged=true", err_text)
                self.assertNotIn("RECOVERY GUIDANCE", err_text)

    def test_completed_release_replaces_staged_or_halted_when_allow_replace_staged_set(
        self,
    ) -> None:
        higher_draft = {"name": "v2.0-rc1", "versionCodes": ["30"], "status": "draft"}
        service = FakePlayService(
            existing_tracks=[
                {
                    "track": "production",
                    "releases": [
                        {"name": "v1.25", "versionCodes": ["26"], "status": "completed"},
                        {
                            "name": "v1.26",
                            "versionCodes": ["27"],
                            "status": "inProgress",
                            "userFraction": 0.5,
                        },
                        higher_draft,
                    ],
                }
            ]
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "production",
                    "--allow-replace-staged",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(
            service.track_updates[0][2]["releases"],
            [
                {"name": "v1.27", "versionCodes": ["28"], "status": "completed"},
                higher_draft,
            ],
        )
        summary_text = self.summary_path.read_text()
        self.assertIn("Replaced staged/halted entries (`--allow-replace-staged`):** `1`", summary_text)
        self.assertIn("Preserved existing track entries:** `1`", summary_text)

    def test_auto_draft_fallback_on_same_edit_preserves_preexisting_lower_draft(self) -> None:
        existing_draft = {"name": "v1.26", "versionCodes": ["27"], "status": "draft"}
        draft_err = _make_http_error(
            400, "Only releases with status draft may be created on draft app."
        )
        service = FakePlayService(
            existing_tracks=[{"track": "internal", "releases": [existing_draft]}],
            validate_errors=[draft_err, None],
        )
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--track",
                    "internal",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(len(service.track_updates), 2)
        # Initial completed attempt dropped lower-vc draft; same-edit draft fallback restored it!
        self.assertEqual(
            service.track_updates[0][2]["releases"],
            [{"name": "v1.27", "versionCodes": ["28"], "status": "completed"}],
        )
        self.assertEqual(
            service.track_updates[1][2]["releases"],
            [
                existing_draft,
                {"name": "v1.27", "versionCodes": ["28"], "status": "draft"},
            ],
        )

    def test_non_404_track_get_http_error_aborts_and_deletes_edit(self) -> None:
        service = FakePlayService(
            track_get_error=_make_http_error(403, "Forbidden reading track.")
        )
        stderr = io.StringIO()
        with (
            mock.patch.object(play_release, "_build_service", return_value=service),
            mock.patch("sys.stderr", stderr),
        ):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 1)
        self.assertEqual(service.bundle_uploads, [])
        self.assertEqual(service.committed_edits, [])
        self.assertEqual(service.deleted_edits, ["edit-1"])
        self.assertIn("403", stderr.getvalue())

    def test_cli_validation_rejects_missing_upload_args_without_download_only(self) -> None:
        cases = [
            ["--expected-version-code", "0", "--output-apk", str(self.output_apk)],
            [
                "--expected-version-code",
                "28",
                "--poll-timeout",
                "0",
                "--download-only",
                "--output-apk",
                str(self.output_apk),
            ],
            ["--expected-version-code", "28", "--output-apk", str(self.output_apk)],
            [
                "--aab",
                str(self.aab_path),
                "--expected-version-code",
                "28",
                "--output-apk",
                str(self.output_apk),
            ],
            [
                "--aab",
                str(self.aab_path),
                "--mapping",
                str(self.mapping_path),
                "--expected-version-code",
                "28",
                "--output-apk",
                str(self.output_apk),
            ],
        ]
        for argv in cases:
            with self.subTest(argv=argv), mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(play_release.main(argv), 1)

    def test_release_notes_loaded_filtered_to_active_listings_and_mapped_by_primary_lang(
        self,
    ) -> None:
        meta_dir = self.tmp / "fastlane" / "metadata" / "android"
        (meta_dir / "en-US" / "changelogs").mkdir(parents=True)
        (meta_dir / "en-US" / "changelogs" / "28.txt").write_text(
            "English v1.27 notes\n", encoding="utf-8"
        )
        (meta_dir / "en-US" / "changelogs" / "default.txt").write_text(
            "Fallback notes\n", encoding="utf-8"
        )
        (meta_dir / "fr-FR" / "changelogs").mkdir(parents=True)
        (meta_dir / "fr-FR" / "changelogs" / "default.txt").write_text(
            "Notes par defaut FR\n", encoding="utf-8"
        )
        (meta_dir / "de-DE" / "changelogs").mkdir(parents=True)
        (meta_dir / "de-DE" / "changelogs" / "28.txt").write_text(
            "Deutsch Notizen\n", encoding="utf-8"
        )

        # Play Console has en-GB (primary match for en-US) and fr-FR (exact), but NOT de-DE.
        service = FakePlayService(listing_locales=["en-GB", "fr-FR"])
        with mock.patch.object(play_release, "_build_service", return_value=service):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--metadata-dir",
                    str(meta_dir),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        rel = service.track_updates[0][2]["releases"][0]
        self.assertEqual(
            rel["releaseNotes"],
            [
                {"language": "fr-FR", "text": "Notes par defaut FR"},
                {"language": "en-GB", "text": "English v1.27 notes"},
            ],
        )
        self.assertIn("Release notes locales:** `fr-FR, en-GB`", self.summary_path.read_text())

    def test_release_notes_fallback_when_listings_forbidden_and_locale_rejected_on_validate(
        self,
    ) -> None:
        meta_dir = self.tmp / "fastlane" / "metadata" / "android"
        (meta_dir / "en-US" / "changelogs").mkdir(parents=True)
        (meta_dir / "en-US" / "changelogs" / "28.txt").write_text("EN notes", encoding="utf-8")
        (meta_dir / "fr-FR" / "changelogs").mkdir(parents=True)
        (meta_dir / "fr-FR" / "changelogs" / "28.txt").write_text("FR notes", encoding="utf-8")

        service = FakePlayService(
            listings_error=_make_http_error(403, "Insufficient permissions to list store listings."),
            validate_errors=[
                _make_http_error(400, "Language fr-FR is not supported for releaseNotes."),
                None,
            ],
        )
        stderr = io.StringIO()
        with (
            mock.patch.object(play_release, "_build_service", return_value=service),
            mock.patch("sys.stderr", stderr),
        ):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--metadata-dir",
                    str(meta_dir),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(len(service.track_updates), 2)
        self.assertEqual(
            service.track_updates[1][2]["releases"][0]["releaseNotes"],
            [{"language": "en-US", "text": "EN notes"}],
        )

    def test_release_notes_validation_rejects_over_500_utf16_units_and_angle_brackets(
        self,
    ) -> None:
        with self.assertRaisesRegex(ValueError, "exceed 500"):
            play_release.validate_release_note_text("a" * 501, "too_long.txt")
        # 251 supplementary-plane emojis = 502 UTF-16 code units (> 500 Play limit)
        with self.assertRaisesRegex(ValueError, "exceed 500"):
            play_release.validate_release_note_text("\U0001F512" * 251, "emoji.txt")
        with self.assertRaisesRegex(ValueError, "without '<' or '>'"):
            play_release.validate_release_note_text("Fixed <24h expiry bug", "brackets.txt")

        bad_meta = self.tmp / "bad_meta"
        (bad_meta / "en-US" / "changelogs").mkdir(parents=True)
        (bad_meta / "en-US" / "changelogs" / "28.txt").write_text("bad <tag>", encoding="utf-8")
        with mock.patch("sys.stderr", io.StringIO()):
            rc = play_release.main(
                [
                    "--aab",
                    str(self.aab_path),
                    "--mapping",
                    str(self.mapping_path),
                    "--metadata-dir",
                    str(bad_meta),
                    "--expected-version-code",
                    "28",
                    "--release-name",
                    "v1.27",
                    "--output-apk",
                    str(self.output_apk),
                ]
            )
        self.assertEqual(rc, 1)

    def test_repository_fastlane_changelogs_are_valid(self) -> None:
        repo_meta = SCRIPTS_DIR.parent / "fastlane" / "metadata" / "android"
        self.assertTrue(repo_meta.is_dir(), f"Expected metadata directory at {repo_meta}")
        count = play_release.validate_all_metadata_changelogs(repo_meta)
        self.assertGreaterEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
