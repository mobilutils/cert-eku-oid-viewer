#!/usr/bin/env python3
"""Upload an Android App Bundle + ProGuard mapping to Google Play and download
the Play-signed universal APK.

Supports recovery when Google Play commit succeeds (or was completed earlier)
and universal APK generation/polling times out:
  - Explicit `--download-only` / `--skip-upload` skips edit creation & upload.
  - Default upload mode inspects Play's existing bundles & tracks before
    uploading: if `expected_version_code` is already committed for the same
    release name or identical AAB SHA-256, upload is safely skipped; if it
    belongs to a different release with a different AAB SHA-256, execution
    fails loudly to catch forgotten `versionCode` increments.
  - Track updates fetch existing track state via `edits.tracks().get(...)`:
    publishing a `draft` preserves existing non-conflicting releases on the
    track; publishing a `completed` release drops superseded lower-`versionCode`
    `completed`/`draft` entries, preserves higher-`versionCode` `draft` entries,
    and refuses to overwrite an active `inProgress` or `halted` release unless
    `--allow-replace-staged` is explicitly set.

Authentication uses Application Default Credentials / GOOGLE_APPLICATION_CREDENTIALS
pointing to a temporary service-account JSON file with scope
https://www.googleapis.com/auth/androidpublisher.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import os
import re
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
MAX_PLAY_RELEASE_NOTES_UNITS = 500
LOCALE_DIR_PATTERN = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$")
CHANGELOG_FILE_PATTERN = re.compile(r"^(?:default|[1-9][0-9]*)\.txt$")


def _http_error_text(err: HttpError) -> str:
    content = ""
    if getattr(err, "content", None):
        content = err.content.decode("utf-8", errors="replace")
    return f"{err} {content}".strip()


def _is_draft_app_error(err: HttpError) -> bool:
    return DRAFT_APP_ERROR_SUBSTRING in _http_error_text(err).lower()


def _is_unsupported_release_notes_error(err: HttpError) -> bool:
    if getattr(err.resp, "status", None) != 400:
        return False
    text = _http_error_text(err).lower()
    return "releasenotes" in text or (
        "language" in text and ("not supported" in text or "invalid" in text or "unsupported" in text)
    )


def _utf16_code_units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def validate_release_note_text(text: str, source_label: str) -> str:
    cleaned = text.strip()
    utf16_len = _utf16_code_units(cleaned)
    char_len = len(cleaned)
    if utf16_len > MAX_PLAY_RELEASE_NOTES_UNITS or char_len > MAX_PLAY_RELEASE_NOTES_UNITS:
        raise ValueError(
            f"Play release notes in {source_label} exceed {MAX_PLAY_RELEASE_NOTES_UNITS} "
            f"characters/UTF-16 units (len={char_len}, utf16={utf16_len})."
        )
    if "<" in cleaned or ">" in cleaned:
        raise ValueError(
            f"Play release notes in {source_label} must be plain text without '<' or '>' "
            f"angle brackets."
        )
    return cleaned


def validate_all_metadata_changelogs(metadata_dir: Path) -> int:
    if not metadata_dir.is_dir():
        raise ValueError(f"Metadata directory does not exist: {metadata_dir}")
    validated_count = 0
    for locale_dir in sorted(metadata_dir.iterdir()):
        if not locale_dir.is_dir() or locale_dir.name.startswith("."):
            continue
        if not LOCALE_DIR_PATTERN.match(locale_dir.name):
            raise ValueError(
                f"Invalid BCP-47 locale directory name under {metadata_dir}: '{locale_dir.name}'"
            )
        changelogs_dir = locale_dir / "changelogs"
        if not changelogs_dir.is_dir():
            continue
        for note_file in sorted(changelogs_dir.iterdir()):
            if not note_file.is_file() or note_file.name.startswith("."):
                continue
            if not CHANGELOG_FILE_PATTERN.match(note_file.name):
                raise ValueError(
                    f"Invalid changelog filename '{note_file}': expected '<versionCode>.txt' or 'default.txt'."
                )
            raw = note_file.read_text(encoding="utf-8")
            validate_release_note_text(raw, str(note_file))
            validated_count += 1
    return validated_count


def load_release_notes_from_metadata(
    metadata_dir: Path | None,
    version_code: int,
) -> list[dict[str, str]]:
    if metadata_dir is None or not metadata_dir.is_dir():
        return []
    notes: list[dict[str, str]] = []
    for locale_dir in sorted(metadata_dir.iterdir()):
        if not locale_dir.is_dir() or not LOCALE_DIR_PATTERN.match(locale_dir.name):
            continue
        changelogs_dir = locale_dir / "changelogs"
        if not changelogs_dir.is_dir():
            continue
        version_file = changelogs_dir / f"{version_code}.txt"
        default_file = changelogs_dir / "default.txt"
        chosen = version_file if version_file.is_file() else (default_file if default_file.is_file() else None)
        if chosen is None:
            continue
        cleaned = validate_release_note_text(chosen.read_text(encoding="utf-8"), str(chosen))
        if not cleaned:
            continue
        notes.append({"language": locale_dir.name, "text": cleaned})
    return notes


def _get_active_listing_locales(
    edits: Any,
    package_name: str,
    edit_id: str,
) -> list[str] | None:
    listings_fn = getattr(edits, "listings", None)
    if listings_fn is None:
        return None
    try:
        resp = listings_fn().list(packageName=package_name, editId=edit_id).execute()
    except HttpError as err:
        print(
            f"Warning: could not query active Play Store Listing locales "
            f"(will attempt configured release note locales directly): {_http_error_text(err)}",
            file=sys.stderr,
        )
        return None
    locales = [
        str(item["language"]).strip()
        for item in (resp.get("listings") or [])
        if isinstance(item, dict) and str(item.get("language") or "").strip()
    ]
    return locales or None


def _filter_release_notes_for_active_listings(
    release_notes: list[dict[str, str]],
    active_locales: list[str] | None,
) -> list[dict[str, str]]:
    if not release_notes or not active_locales:
        return copy.deepcopy(release_notes)

    canonical_by_lower = {loc.lower(): loc for loc in active_locales}
    matched_notes: list[dict[str, str]] = []
    used_active_lower: set[str] = set()
    unmatched_notes: list[dict[str, str]] = []

    for entry in release_notes:
        lang = entry["language"]
        canonical = canonical_by_lower.get(lang.lower())
        if canonical is not None:
            matched_notes.append({"language": canonical, "text": entry["text"]})
            used_active_lower.add(canonical.lower())
        else:
            unmatched_notes.append(entry)

    for entry in unmatched_notes:
        lang = entry["language"]
        primary = lang.split("-", 1)[0].lower()
        candidates = [
            loc
            for loc in active_locales
            if loc.lower() not in used_active_lower and loc.split("-", 1)[0].lower() == primary
        ]
        if len(candidates) == 1:
            target_loc = candidates[0]
            print(
                f"Mapping Play release notes locale '{lang}' to active Store Listing locale '{target_loc}'."
            )
            matched_notes.append({"language": target_loc, "text": entry["text"]})
            used_active_lower.add(target_loc.lower())
        else:
            print(
                f"Skipping Play release notes for locale '{lang}' "
                f"(not active in Play Store Listing locales: {active_locales})."
            )

    return matched_notes


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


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


def _release_version_codes(release: dict[str, Any]) -> list[int]:
    codes: list[int] = []
    for raw_vc in release.get("versionCodes", []) or []:
        try:
            codes.append(int(raw_vc))
        except (TypeError, ValueError):
            continue
    return codes


def _format_release_summary(release: dict[str, Any]) -> str:
    name = str(release.get("name") or "<unnamed>")
    status = str(release.get("status") or "unknown")
    vcs = [str(vc) for vc in (release.get("versionCodes") or [])]
    summary = f"name='{name}', status='{status}', versionCodes={vcs}"
    if "userFraction" in release and release.get("userFraction") is not None:
        summary += f", userFraction={release['userFraction']}"
    return summary


def _get_track_releases(
    edits: Any,
    package_name: str,
    edit_id: str,
    track: str,
) -> list[dict[str, Any]]:
    try:
        resp = (
            edits.tracks()
            .get(
                packageName=package_name,
                editId=edit_id,
                track=track,
            )
            .execute()
        )
    except HttpError as err:
        if getattr(err.resp, "status", None) == 404:
            return []
        raise
    releases = resp.get("releases") or []
    return [copy.deepcopy(rel) for rel in releases if isinstance(rel, dict)]


def _check_staged_or_halted_guard(
    track: str,
    existing_releases: list[dict[str, Any]],
    allow_replace_staged: bool,
) -> list[dict[str, Any]]:
    blocking = [
        rel
        for rel in existing_releases
        if str(rel.get("status") or "") in {"inProgress", "halted"}
    ]
    if blocking and not allow_replace_staged:
        details = "; ".join(_format_release_summary(rel) for rel in blocking)
        raise RuntimeError(
            f"Target Google Play track '{track}' currently has an active staged or halted "
            f"release ({details}). Refusing to overwrite it with a 100% 'completed' release. "
            f"Finish or manage the rollout in Google Play Console, publish with "
            f"--release-status draft (workflow input release_status=draft), or pass "
            f"--allow-replace-staged (workflow input allow_replace_staged=true) to replace it."
        )
    return blocking


def _build_track_releases(
    track: str,
    existing_releases: list[dict[str, Any]],
    version_code: int,
    release_name: str,
    status: str,
    allow_replace_staged: bool = False,
    release_notes: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    new_release: dict[str, Any] = {
        "name": release_name,
        "versionCodes": [str(version_code)],
        "status": status,
    }
    if release_notes:
        new_release["releaseNotes"] = copy.deepcopy(release_notes)

    if status == "draft":
        preserved: list[dict[str, Any]] = []
        for rel in existing_releases:
            rel_vcs = _release_version_codes(rel)
            rel_status = str(rel.get("status") or "")
            rel_name = str(rel.get("name") or "")
            if version_code in rel_vcs:
                continue
            if rel_status == "draft" and rel_name == release_name:
                continue
            preserved.append(copy.deepcopy(rel))
        if preserved:
            details = "; ".join(_format_release_summary(rel) for rel in preserved)
            print(
                f"Preserving {len(preserved)} existing release(s) on track '{track}' "
                f"alongside draft '{release_name}': {details}"
            )
        return preserved + [new_release]

    replaced_staged = _check_staged_or_halted_guard(
        track=track,
        existing_releases=existing_releases,
        allow_replace_staged=allow_replace_staged,
    )
    if replaced_staged:
        details = "; ".join(_format_release_summary(rel) for rel in replaced_staged)
        print(
            f"Replacing {len(replaced_staged)} staged/halted release(s) on track '{track}' "
            f"(--allow-replace-staged): {details}"
        )

    preserved_higher_drafts: list[dict[str, Any]] = []
    for rel in existing_releases:
        rel_status = str(rel.get("status") or "")
        rel_vcs = _release_version_codes(rel)
        if rel_status == "draft" and rel_vcs and all(vc > version_code for vc in rel_vcs):
            preserved_higher_drafts.append(copy.deepcopy(rel))
        elif rel_status == "draft":
            print(
                f"Dropping superseded draft release on track '{track}': "
                f"{_format_release_summary(rel)}"
            )

    if preserved_higher_drafts:
        details = "; ".join(_format_release_summary(rel) for rel in preserved_higher_drafts)
        print(
            f"Preserving {len(preserved_higher_drafts)} higher-versionCode draft release(s) "
            f"on track '{track}': {details}"
        )

    return [new_release] + preserved_higher_drafts


def _update_track(
    edits: Any,
    package_name: str,
    edit_id: str,
    track: str,
    version_code: int,
    release_name: str,
    status: str,
    existing_releases: list[dict[str, Any]] | None = None,
    allow_replace_staged: bool = False,
    release_notes: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    prior_releases = (
        existing_releases
        if existing_releases is not None
        else _get_track_releases(edits, package_name, edit_id, track)
    )
    merged_releases = _build_track_releases(
        track=track,
        existing_releases=prior_releases,
        version_code=version_code,
        release_name=release_name,
        status=status,
        allow_replace_staged=allow_replace_staged,
        release_notes=release_notes,
    )
    edits.tracks().update(
        packageName=package_name,
        editId=edit_id,
        track=track,
        body={"releases": merged_releases},
    ).execute()
    return merged_releases


def _delete_edit_quietly(edits: Any, package_name: str, edit_id: str) -> None:
    try:
        edits.delete(packageName=package_name, editId=edit_id).execute()
    except Exception:
        pass


def _find_bundle_in_edit(
    edits: Any,
    package_name: str,
    edit_id: str,
    version_code: int,
) -> dict[str, Any] | None:
    resp = edits.bundles().list(packageName=package_name, editId=edit_id).execute()
    for bundle in resp.get("bundles", []) or []:
        raw_vc = bundle.get("versionCode")
        try:
            if raw_vc is not None and int(raw_vc) == version_code:
                return bundle
        except (TypeError, ValueError):
            continue
    return None


def _inspect_tracks_for_version(
    edits: Any,
    package_name: str,
    edit_id: str,
    version_code: int,
) -> dict[str, dict[str, Any]]:
    resp = edits.tracks().list(packageName=package_name, editId=edit_id).execute()
    matches: dict[str, dict[str, Any]] = {}
    for track_obj in resp.get("tracks", []) or []:
        track_name = str(track_obj.get("track") or "")
        if not track_name:
            continue
        for release in track_obj.get("releases", []) or []:
            for raw_vc in release.get("versionCodes", []) or []:
                try:
                    if int(raw_vc) == version_code:
                        matches[track_name] = release
                        break
                except (TypeError, ValueError):
                    continue
            if track_name in matches:
                break
    return matches


def _ensure_bundle_and_mapping_in_edit(
    edits: Any,
    package_name: str,
    edit_id: str,
    aab_path: Path,
    mapping_path: Path,
    expected_version_code: int,
    skip_bundle_upload: bool = False,
) -> None:
    if skip_bundle_upload:
        print(
            f"Bundle versionCode={expected_version_code} is already in Play's bundle "
            f"library; skipping duplicate AAB upload."
        )
    else:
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
        apkVersionCode=expected_version_code,
        deobfuscationFileType="proguard",
        media_body=mapping_media,
    ).execute()
    print("Deobfuscation mapping uploaded.")


def upload_and_commit(
    service: Any,
    package_name: str,
    aab_path: Path,
    mapping_path: Path,
    track: str,
    expected_version_code: int,
    release_name: str,
    requested_status: str,
    allow_replace_staged: bool = False,
    release_notes: list[dict[str, str]] | None = None,
) -> str:
    edits = service.edits()
    edit_id = edits.insert(packageName=package_name, body={}).execute()["id"]
    print(f"Created Play edit session: {edit_id}")

    try:
        existing_bundle = _find_bundle_in_edit(
            edits, package_name, edit_id, expected_version_code
        )
        skip_bundle_upload = False

        if existing_bundle is not None:
            local_sha256 = _sha256_file(aab_path)
            remote_sha256 = str(existing_bundle.get("sha256") or "").strip().lower()
            sha256_matches = bool(remote_sha256 and remote_sha256 == local_sha256)
            track_matches = _inspect_tracks_for_version(
                edits, package_name, edit_id, expected_version_code
            )
            target_release = track_matches.get(track)

            if target_release is not None:
                existing_name = str(target_release.get("name") or "")
                existing_status = str(target_release.get("status") or "already_uploaded")
                if existing_name == release_name or sha256_matches:
                    print(
                        f"Bundle versionCode={expected_version_code} is already committed "
                        f"on track '{track}' (release='{existing_name or release_name}', "
                        f"status='{existing_status}'); skipping upload and proceeding to "
                        f"universal APK download."
                    )
                    _delete_edit_quietly(edits, package_name, edit_id)
                    _append_step_summary(
                        f"### Google Play Upload Skipped (Already Committed)\n\n"
                        f"`versionCode={expected_version_code}` is already committed on "
                        f"Google Play; continuing directly to universal APK download.\n\n"
                        f"- **Track:** `{track}`\n"
                        f"- **Release:** `{existing_name or release_name}` "
                        f"(`versionCode={expected_version_code}`)\n"
                        f"- **Existing status:** `{existing_status}`"
                    )
                    return existing_status

                raise RuntimeError(
                    f"versionCode={expected_version_code} already exists on Google Play "
                    f"track '{track}' under release '{existing_name}' (expected "
                    f"'{release_name}', and AAB SHA-256 differs). Increment versionCode "
                    f"in app/build.gradle.kts for a new release, or run with "
                    f"--download-only if recovering an already-uploaded release."
                )

            same_name_other_tracks = [
                t for t, rel in track_matches.items() if rel.get("name") == release_name
            ]
            conflicting_other_tracks = [
                (t, str(rel.get("name") or ""))
                for t, rel in track_matches.items()
                if rel.get("name") != release_name
            ]

            if conflicting_other_tracks and not sha256_matches:
                other_track, other_name = conflicting_other_tracks[0]
                raise RuntimeError(
                    f"versionCode={expected_version_code} already exists on Google Play "
                    f"track '{other_track}' under release '{other_name}' (expected "
                    f"'{release_name}', and AAB SHA-256 differs). Increment versionCode "
                    f"in app/build.gradle.kts for a new release, or run with "
                    f"--download-only if recovering an already-uploaded release."
                )

            if sha256_matches or same_name_other_tracks:
                skip_bundle_upload = True
            else:
                raise RuntimeError(
                    f"versionCode={expected_version_code} already exists in Google Play's "
                    f"bundle library with a different SHA-256 "
                    f"({remote_sha256 or 'unknown'} != {local_sha256}) and no matching "
                    f"'{release_name}' track release. Increment versionCode for a new "
                    f"release, or run with --download-only to download the existing APK."
                )

        initial_status = "draft" if requested_status == "draft" else "completed"
        existing_track_releases = _get_track_releases(edits, package_name, edit_id, track)
        replaced_staged: list[dict[str, Any]] = []
        if initial_status == "completed":
            replaced_staged = _check_staged_or_halted_guard(
                track=track,
                existing_releases=existing_track_releases,
                allow_replace_staged=allow_replace_staged,
            )

        _ensure_bundle_and_mapping_in_edit(
            edits=edits,
            package_name=package_name,
            edit_id=edit_id,
            aab_path=aab_path,
            mapping_path=mapping_path,
            expected_version_code=expected_version_code,
            skip_bundle_upload=skip_bundle_upload,
        )

        effective_notes: list[dict[str, str]] = []
        if release_notes:
            active_locales = _get_active_listing_locales(edits, package_name, edit_id)
            effective_notes = _filter_release_notes_for_active_listings(
                release_notes, active_locales
            )
            if effective_notes:
                langs = ", ".join(item["language"] for item in effective_notes)
                print(f"Attaching Play release notes for locale(s): {langs}")

        def _update_and_validate_with_note_fallback(
            current_edit_id: str,
            status_to_apply: str,
            track_snapshot: list[dict[str, Any]],
        ) -> list[dict[str, Any]]:
            nonlocal effective_notes
            while True:
                try:
                    committed = _update_track(
                        edits,
                        package_name,
                        current_edit_id,
                        track,
                        expected_version_code,
                        release_name,
                        status_to_apply,
                        existing_releases=track_snapshot,
                        allow_replace_staged=allow_replace_staged,
                        release_notes=effective_notes,
                    )
                    print(
                        f"Assigned release '{release_name}' to track '{track}' "
                        f"with status='{status_to_apply}'."
                    )
                    edits.validate(packageName=package_name, editId=current_edit_id).execute()
                    return committed
                except HttpError as note_err:
                    if effective_notes and _is_unsupported_release_notes_error(note_err):
                        en_only = [
                            n for n in effective_notes if n["language"].lower() == "en-us"
                        ]
                        if len(effective_notes) > 1 and en_only and en_only != effective_notes:
                            print(
                                f"Warning: Play rejected one or more release note locales; "
                                f"retrying with en-US only: {_http_error_text(note_err)}",
                                file=sys.stderr,
                            )
                            effective_notes = en_only
                            continue
                        print(
                            f"Warning: Play rejected release notes payload; retrying without "
                            f"releaseNotes: {_http_error_text(note_err)}",
                            file=sys.stderr,
                        )
                        effective_notes = []
                        continue
                    raise

        applied_status = initial_status
        fell_back_to_draft = False
        commit_attempted = False

        try:
            committed_releases = _update_and_validate_with_note_fallback(
                edit_id,
                applied_status,
                existing_track_releases,
            )
            commit_attempted = True
            edits.commit(packageName=package_name, editId=edit_id).execute()
        except HttpError as err:
            if (
                requested_status == "auto"
                and initial_status == "completed"
                and _is_draft_app_error(err)
            ):
                applied_status = "draft"
                fell_back_to_draft = True
                replaced_staged = []
                if not commit_attempted:
                    print(
                        "Google Play reported the app is still in draft state before commit; "
                        "updating active edit to status='draft'.",
                        file=sys.stderr,
                    )
                    committed_releases = _update_and_validate_with_note_fallback(
                        edit_id,
                        applied_status,
                        existing_track_releases,
                    )
                    edits.commit(packageName=package_name, editId=edit_id).execute()
                else:
                    print(
                        "Google Play rejected commit because the app is still in draft state; "
                        "discarding failed edit and retrying in a fresh edit with status='draft'.",
                        file=sys.stderr,
                    )
                    _delete_edit_quietly(edits, package_name, edit_id)
                    edit_id = edits.insert(packageName=package_name, body={}).execute()["id"]
                    print(f"Created fresh retry Play edit session: {edit_id}")
                    retry_track_releases = _get_track_releases(
                        edits, package_name, edit_id, track
                    )
                    retained_bundle = _find_bundle_in_edit(
                        edits, package_name, edit_id, expected_version_code
                    )
                    _ensure_bundle_and_mapping_in_edit(
                        edits=edits,
                        package_name=package_name,
                        edit_id=edit_id,
                        aab_path=aab_path,
                        mapping_path=mapping_path,
                        expected_version_code=expected_version_code,
                        skip_bundle_upload=(retained_bundle is not None),
                    )
                    committed_releases = _update_and_validate_with_note_fallback(
                        edit_id,
                        applied_status,
                        retry_track_releases,
                    )
                    edits.commit(packageName=package_name, editId=edit_id).execute()
            else:
                raise

        print(f"Committed Play edit {edit_id} (track='{track}', status='{applied_status}').")

        extra_notes = ""
        if effective_notes:
            langs = ", ".join(item["language"] for item in effective_notes)
            extra_notes += f"\n- **Release notes locales:** `{langs}`"
        preserved_count = max(0, len(committed_releases) - 1)
        if preserved_count:
            extra_notes += f"\n- **Preserved existing track entries:** `{preserved_count}`"
        if replaced_staged:
            extra_notes += (
                f"\n- **Replaced staged/halted entries (`--allow-replace-staged`):** "
                f"`{len(replaced_staged)}`"
            )

        if fell_back_to_draft:
            _append_step_summary(
                f"### Google Play Release Created as Draft\n\n"
                f"Google Play rejected `status: \"completed\"` because **{package_name}** "
                f"is still in draft state (initial store onboarding not yet published).\n\n"
                f"- **Track:** `{track}`\n"
                f"- **Release:** `{release_name}` (`versionCode={expected_version_code}`)\n"
                f"- **Applied status:** `draft`{extra_notes}\n\n"
                f"Open Google Play Console to review and roll out this draft release when ready."
            )
        else:
            _append_step_summary(
                f"### Google Play Release Committed\n\n"
                f"- **Track:** `{track}`\n"
                f"- **Release:** `{release_name}` (`versionCode={expected_version_code}`)\n"
                f"- **Applied status:** `{applied_status}`{extra_notes}"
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


def _emit_post_commit_recovery_guidance(
    package_name: str,
    version_code: int,
    track: str,
    applied_status: str,
    release_name: str | None,
    output_apk: Path,
) -> None:
    tag_hint = release_name or "<tag>"
    gh_cmd = (
        f"gh workflow run release.yml --ref {tag_hint} "
        f"-f tag={tag_hint} -f track={track} -f download_only=true"
    )
    cli_cmd = (
        f"python scripts/play_release.py --download-only "
        f"--package-name {package_name} "
        f"--expected-version-code {version_code} "
        f"--output-apk {output_apk}"
    )
    print(
        "\n"
        "========================================================================\n"
        f"RECOVERY GUIDANCE: Google Play release versionCode={version_code} IS ALREADY\n"
        f"COMMITTED (track='{track}', status='{applied_status}').\n"
        "Do NOT bump versionCode just to recover GitHub Release publication.\n\n"
        "To finish downloading the Play-signed universal APK and publish the\n"
        "GitHub Release:\n"
        "  1. In GitHub Actions, click 'Re-run failed jobs' on this workflow run,\n"
        "     OR dispatch release.yml in download-only mode:\n"
        f"       {gh_cmd}\n"
        "  2. Or run the script directly with --download-only:\n"
        f"       {cli_cmd}\n"
        "========================================================================",
        file=sys.stderr,
    )
    _append_step_summary(
        f"### Action Required: Universal APK Download Failed After Play Commit\n\n"
        f"Google Play **already committed** `versionCode={version_code}` "
        f"(track `{track}`, status `{applied_status}`), so **do not bump `versionCode`** "
        f"just to publish the GitHub Release.\n\n"
        f"#### Recovery options\n\n"
        f"1. **Re-run failed jobs** on this GitHub Actions run (auto-detects the "
        f"committed `versionCode` and skips duplicate upload), **or** trigger "
        f"`workflow_dispatch` with `download_only=true`:\n"
        f"   ```bash\n"
        f"   {gh_cmd}\n"
        f"   ```\n"
        f"2. **Local CLI recovery (`--download-only`):**\n"
        f"   ```bash\n"
        f"   {cli_cmd}\n"
        f"   ```"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Upload AAB + ProGuard mapping to Google Play and download the universal APK."
    )
    parser.add_argument("--package-name", default=DEFAULT_PACKAGE_NAME)
    parser.add_argument(
        "--aab",
        type=Path,
        default=None,
        help="Path to app-release.aab (required unless --download-only / --skip-upload)",
    )
    parser.add_argument(
        "--mapping",
        type=Path,
        default=None,
        help="Path to R8/ProGuard mapping.txt (required unless --download-only / --skip-upload)",
    )
    parser.add_argument("--expected-version-code", type=int, required=True)
    parser.add_argument(
        "--release-name",
        default=None,
        help="Release name shown in Play Console (required unless --download-only / --skip-upload)",
    )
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
    parser.add_argument(
        "--metadata-dir",
        type=Path,
        default=None,
        help=(
            "Optional Fastlane-style Android metadata directory "
            "(e.g. fastlane/metadata/android) containing <locale>/changelogs/<versionCode>.txt"
        ),
    )
    parser.add_argument(
        "--allow-replace-staged",
        action="store_true",
        help=(
            "Allow a 'completed' release update to replace an existing 'inProgress' "
            "(staged rollout) or 'halted' release on the target track."
        ),
    )
    parser.add_argument(
        "--download-only",
        "--skip-upload",
        dest="download_only",
        action="store_true",
        help=(
            "Skip Play bundle/mapping upload and track commit; directly poll and download "
            "the Play-signed universal APK for --expected-version-code."
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.expected_version_code <= 0:
        print("Error: --expected-version-code must be positive.", file=sys.stderr)
        return 1
    if args.poll_timeout <= 0:
        print("Error: --poll-timeout must be positive.", file=sys.stderr)
        return 1

    if not args.download_only:
        if args.aab is None:
            print("Error: --aab is required unless --download-only is set.", file=sys.stderr)
            return 1
        if not args.aab.is_file():
            print(f"Error: AAB file not found: {args.aab}", file=sys.stderr)
            return 1
        if args.mapping is None:
            print("Error: --mapping is required unless --download-only is set.", file=sys.stderr)
            return 1
        if not args.mapping.is_file():
            print(f"Error: mapping file not found: {args.mapping}", file=sys.stderr)
            return 1
        if not args.release_name:
            print(
                "Error: --release-name is required unless --download-only is set.",
                file=sys.stderr,
            )
            return 1

    release_notes: list[dict[str, str]] = []
    if not args.download_only and args.metadata_dir is not None:
        try:
            release_notes = load_release_notes_from_metadata(
                args.metadata_dir, args.expected_version_code
            )
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            print(f"Error loading Play release notes: {exc}", file=sys.stderr)
            return 1

    play_committed = False
    applied_status = "download_only"

    try:
        service = _build_service()
        if args.download_only:
            print(
                f"Download-only mode enabled: skipping Play upload/commit for "
                f"{args.package_name} versionCode={args.expected_version_code}."
            )
        else:
            applied_status = upload_and_commit(
                service=service,
                package_name=args.package_name,
                aab_path=args.aab,
                mapping_path=args.mapping,
                track=args.track,
                expected_version_code=args.expected_version_code,
                release_name=args.release_name,
                requested_status=args.release_status,
                allow_replace_staged=args.allow_replace_staged,
                release_notes=release_notes,
            )
            play_committed = True

        poll_and_download_universal_apk(
            service=service,
            package_name=args.package_name,
            version_code=args.expected_version_code,
            output_apk=args.output_apk,
            timeout_seconds=args.poll_timeout,
        )

        if args.download_only:
            release_label = (
                f"`{args.release_name}` (`versionCode={args.expected_version_code}`)"
                if args.release_name
                else f"`versionCode={args.expected_version_code}`"
            )
            _append_step_summary(
                f"### Google Play Universal APK Downloaded (Download-Only Recovery)\n\n"
                f"- **Package:** `{args.package_name}`\n"
                f"- **Release:** {release_label}\n"
                f"- **Output APK:** `{args.output_apk.name}`"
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
        if play_committed or args.download_only:
            _emit_post_commit_recovery_guidance(
                package_name=args.package_name,
                version_code=args.expected_version_code,
                track=args.track,
                applied_status=applied_status,
                release_name=args.release_name,
                output_apk=args.output_apk,
            )
        return 1
    except Exception as err:
        print(f"Release script failed: {err}", file=sys.stderr)
        if play_committed or args.download_only:
            _emit_post_commit_recovery_guidance(
                package_name=args.package_name,
                version_code=args.expected_version_code,
                track=args.track,
                applied_status=applied_status,
                release_name=args.release_name,
                output_apk=args.output_apk,
            )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
