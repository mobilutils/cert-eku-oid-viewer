#!/usr/bin/env python3
"""Upload an Android App Bundle + ProGuard mapping to Google Play and download
the Play-signed universal APK.

Authentication uses Application Default Credentials / GOOGLE_APPLICATION_CREDENTIALS
pointing to a temporary service-account JSON file with scope
https://www.googleapis.com/auth/androidpublisher.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import Any

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from googleapiclient.http import MediaFileUpload, MediaIoBaseDownload

ANDROID_PUBLISHER_SCOPE = "https://www.googleapis.com/auth/androidpublisher"
DRAFT_APP_ERROR_SUBSTRING = "only releases with status draft may be created on draft app"
DEFAULT_PACKAGE_NAME = "io.github.mobilutils.cert_eku_oid_viewer"
POLL_TIMEOUT_SECONDS = 300
POLL_INITIAL_DELAY_SECONDS = 5.0
POLL_MAX_DELAY_SECONDS = 30.0
POLL_BACKOFF_FACTOR = 1.5
TRANSIENT_HTTP_STATUSES = {404, 409, 429, 500, 502, 503, 504}


def _http_error_text(err: HttpError) -> str:
    content = ""
    if getattr(err, "content", None):
        content = err.content.decode("utf-8", errors="replace")
    return f"{err} {content}".strip()


def _is_draft_app_error(err: HttpError) -> bool:
    return DRAFT_APP_ERROR_SUBSTRING in _http_error_text(err).lower()


def _append_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    try:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(markdown.rstrip() + "\n\n")
    except OSError as exc:
        print(f"Warning: could not write GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr)


def _write_github_output(values: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value}\n")


def _build_service() -> Any:
    credentials_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    if not credentials_path or not Path(credentials_path).is_file():
        raise RuntimeError(
            "GOOGLE_APPLICATION_CREDENTIALS must point to an existing service account JSON file."
        )
    credentials, _ = google.auth.default(scopes=[ANDROID_PUBLISHER_SCOPE])
    return build("androidpublisher", "v3", credentials=credentials, cache_discovery=False)


def _update_track(
    edits: Any,
    package_name: str,
    edit_id: str,
    track: str,
    version_code: int,
    release_name: str,
    status: str,
) -> None:
    release_body = {
        "name": release_name,
        "versionCodes": [str(version_code)],
        "status": status,
    }
    edits.tracks().update(
        packageName=package_name,
        editId=edit_id,
        track=track,
        body={"releases": [release_body]},
    ).execute()


def _delete_edit_quietly(edits: Any, package_name: str, edit_id: str) -> None:
    try:
        edits.delete(packageName=package_name, editId=edit_id).execute()
    except Exception:
        pass


def upload_and_commit(
    service: Any,
    package_name: str,
    aab_path: Path,
    mapping_path: Path,
    track: str,
    expected_version_code: int,
    release_name: str,
    requested_status: str,
) -> str:
    edits = service.edits()
    edit_id = edits.insert(packageName=package_name, body={}).execute()["id"]
    print(f"Created Play edit session: {edit_id}")

    try:
        print(f"Uploading bundle: {aab_path.name}")
        bundle_media = MediaFileUpload(
            str(aab_path),
            mimetype="application/octet-stream",
            resumable=True,
        )
        bundle_resp = edits.bundles().upload(
            packageName=package_name,
            editId=edit_id,
            media_body=bundle_media,
        ).execute()

        uploaded_version_code = int(bundle_resp["versionCode"])
        if uploaded_version_code != expected_version_code:
            raise RuntimeError(
                f"Uploaded AAB versionCode ({uploaded_version_code}) does not match "
                f"expected versionCode ({expected_version_code})."
            )
        print(f"Bundle uploaded and verified: versionCode={uploaded_version_code}")

        print(f"Uploading ProGuard/R8 mapping: {mapping_path.name}")
        mapping_media = MediaFileUpload(
            str(mapping_path),
            mimetype="application/octet-stream",
            resumable=True,
        )
        edits.deobfuscationfiles().upload(
            packageName=package_name,
            editId=edit_id,
            apkVersionCode=uploaded_version_code,
            deobfuscationFileType="proguard",
            media_body=mapping_media,
        ).execute()
        print("Deobfuscation mapping uploaded.")

        initial_status = "draft" if requested_status == "draft" else "completed"
        applied_status = initial_status
        fell_back_to_draft = False

        try:
            _update_track(
                edits,
                package_name,
                edit_id,
                track,
                uploaded_version_code,
                release_name,
                applied_status,
            )
            print(f"Assigned release '{release_name}' to track '{track}' with status='{applied_status}'.")
            edits.commit(packageName=package_name, editId=edit_id).execute()
        except HttpError as err:
            if requested_status == "auto" and initial_status == "completed" and _is_draft_app_error(err):
                print(
                    "Google Play reported the app is still in draft state; "
                    "retrying release assignment with status='draft'.",
                    file=sys.stderr,
                )
                applied_status = "draft"
                fell_back_to_draft = True
                _update_track(
                    edits,
                    package_name,
                    edit_id,
                    track,
                    uploaded_version_code,
                    release_name,
                    applied_status,
                )
                edits.commit(packageName=package_name, editId=edit_id).execute()
            else:
                raise

        print(f"Committed Play edit {edit_id} (track='{track}', status='{applied_status}').")

        if fell_back_to_draft:
            _append_step_summary(
                f"### Google Play Release Created as Draft\n\n"
                f"Google Play rejected `status: \"completed\"` because **{package_name}** "
                f"is still in draft state (initial store onboarding not yet published).\n\n"
                f"- **Track:** `{track}`\n"
                f"- **Release:** `{release_name}` (`versionCode={uploaded_version_code}`)\n"
                f"- **Applied status:** `draft`\n\n"
                f"Open Google Play Console to review and roll out this draft release when ready."
            )
        else:
            _append_step_summary(
                f"### Google Play Release Committed\n\n"
                f"- **Track:** `{track}`\n"
                f"- **Release:** `{release_name}` (`versionCode={uploaded_version_code}`)\n"
                f"- **Applied status:** `{applied_status}`"
            )

        return applied_status
    except Exception:
        _delete_edit_quietly(edits, package_name, edit_id)
        raise


def poll_and_download_universal_apk(
    service: Any,
    package_name: str,
    version_code: int,
    output_apk: Path,
    timeout_seconds: int = POLL_TIMEOUT_SECONDS,
) -> None:
    generated_apks = service.generatedapks()
    deadline = time.monotonic() + timeout_seconds
    delay = POLL_INITIAL_DELAY_SECONDS
    attempt = 0
    download_id: str | None = None

    while True:
        attempt += 1
        try:
            resp = generated_apks.list(
                packageName=package_name,
                versionCode=version_code,
            ).execute()
            for item in resp.get("generatedApks", []):
                universal = item.get("generatedUniversalApk")
                if universal and universal.get("downloadId"):
                    download_id = str(universal["downloadId"])
                    break
            if download_id:
                print(
                    f"Found generatedUniversalApk downloadId on attempt {attempt} "
                    f"for versionCode={version_code}."
                )
                break
            print(
                f"Attempt {attempt}: universal APK not ready yet for "
                f"versionCode={version_code}."
            )
        except HttpError as err:
            status_code = getattr(err.resp, "status", None)
            if status_code not in TRANSIENT_HTTP_STATUSES:
                raise
            print(
                f"Attempt {attempt}: transient HTTP {status_code} while polling "
                f"generatedApks: {err}"
            )

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"Timed out after {timeout_seconds}s waiting for generatedUniversalApk "
                f"for {package_name} versionCode={version_code}."
            )
        sleep_for = min(delay, remaining)
        print(f"Retrying in {sleep_for:.1f}s...")
        time.sleep(sleep_for)
        delay = min(delay * POLL_BACKOFF_FACTOR, POLL_MAX_DELAY_SECONDS)

    output_apk.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_apk.with_suffix(output_apk.suffix + ".tmp")

    print(f"Downloading Play-signed universal APK to {output_apk}...")
    request = generated_apks.download_media(
        packageName=package_name,
        versionCode=version_code,
        downloadId=download_id,
    )
    try:
        with open(tmp_path, "wb") as fh:
            downloader = MediaIoBaseDownload(fh, request)
            done = False
            while not done:
                _, done = downloader.next_chunk()
        size = tmp_path.stat().st_size
        if size == 0:
            raise RuntimeError("Downloaded universal APK is empty.")
        os.replace(tmp_path, output_apk)
        print(f"Downloaded universal APK ({size} bytes): {output_apk}")
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Upload AAB + ProGuard mapping to Google Play and download the universal APK."
    )
    parser.add_argument("--package-name", default=DEFAULT_PACKAGE_NAME)
    parser.add_argument("--aab", type=Path, required=True, help="Path to app-release.aab")
    parser.add_argument("--mapping", type=Path, required=True, help="Path to R8/ProGuard mapping.txt")
    parser.add_argument("--expected-version-code", type=int, required=True)
    parser.add_argument("--release-name", required=True, help="Release name shown in Play Console")
    parser.add_argument("--track", default="production", help="Target Play track (default: production)")
    parser.add_argument(
        "--release-status",
        choices=("auto", "completed", "draft"),
        default="auto",
        help="Release status: auto tries completed and falls back to draft on draft apps.",
    )
    parser.add_argument("--output-apk", type=Path, required=True, help="Output path for universal APK")
    parser.add_argument(
        "--poll-timeout",
        type=int,
        default=POLL_TIMEOUT_SECONDS,
        help="Max seconds to poll for generatedUniversalApk (default: 300)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not args.aab.is_file():
        print(f"Error: AAB file not found: {args.aab}", file=sys.stderr)
        return 1
    if not args.mapping.is_file():
        print(f"Error: mapping file not found: {args.mapping}", file=sys.stderr)
        return 1
    if args.expected_version_code <= 0:
        print("Error: --expected-version-code must be positive.", file=sys.stderr)
        return 1
    if args.poll_timeout <= 0:
        print("Error: --poll-timeout must be positive.", file=sys.stderr)
        return 1

    try:
        service = _build_service()
        applied_status = upload_and_commit(
            service=service,
            package_name=args.package_name,
            aab_path=args.aab,
            mapping_path=args.mapping,
            track=args.track,
            expected_version_code=args.expected_version_code,
            release_name=args.release_name,
            requested_status=args.release_status,
        )
        poll_and_download_universal_apk(
            service=service,
            package_name=args.package_name,
            version_code=args.expected_version_code,
            output_apk=args.output_apk,
            timeout_seconds=args.poll_timeout,
        )
        _write_github_output(
            {
                "applied_status": applied_status,
                "version_code": str(args.expected_version_code),
                "apk_path": str(args.output_apk),
            }
        )
        return 0
    except HttpError as err:
        print(f"Google Play API error: {_http_error_text(err)}", file=sys.stderr)
        return 1
    except Exception as err:
        print(f"Release script failed: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
