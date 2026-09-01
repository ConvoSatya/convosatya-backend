from __future__ import annotations

import json
import os
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Optional

import requests
from cryptography.fernet import Fernet

from cloud_db import get_connection
from cloud_drive_crypto import decrypt_drive_secret, encrypt_drive_secret

BACKUP_FILENAME = "active_conversation.enc.json"


# ---------------------------------------------------------------------
# Encryption helpers
# ---------------------------------------------------------------------


def _get_backup_fernet() -> Fernet:
    key = os.getenv("FAUST_DRIVE_BACKUP_KEY", "").strip()

    if not key:
        raise RuntimeError("Missing FAUST_DRIVE_BACKUP_KEY environment variable.")

    return Fernet(key.encode("utf-8"))


def _encrypt_snapshot(snapshot: Dict[str, Any]) -> bytes:
    payload = {
        "format": "faust_drive_backup_v1",
        "encrypted_at": datetime.now(timezone.utc).isoformat(),
        "snapshot": snapshot,
    }

    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return _get_backup_fernet().encrypt(raw)


def _decrypt_snapshot(encrypted_bytes: bytes) -> Dict[str, Any]:
    raw = _get_backup_fernet().decrypt(encrypted_bytes)
    payload = json.loads(raw.decode("utf-8"))

    if not isinstance(payload, dict):
        raise ValueError("Invalid FAUST backup payload.")

    if payload.get("format") != "faust_drive_backup_v1":
        raise ValueError("Unsupported FAUST backup format.")

    snapshot = payload.get("snapshot")
    if not isinstance(snapshot, dict):
        raise ValueError("Invalid FAUST backup snapshot.")

    return snapshot


# ---------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------


def init_drive_backup_columns() -> None:
    sql = """
    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_backup_file_id TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_backup_file_name TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_backup_updated_at TIMESTAMPTZ;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()


# ---------------------------------------------------------------------
# Token helpers
# ---------------------------------------------------------------------


def _google_oauth_config() -> Dict[str, str]:
    client_id = os.getenv("GOOGLE_DRIVE_CLIENT_ID", "").strip()
    client_secret = os.getenv("GOOGLE_DRIVE_CLIENT_SECRET", "").strip()

    if not client_id:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_ID.")

    if not client_secret:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_SECRET.")

    return {
        "client_id": client_id,
        "client_secret": client_secret,
    }


def _get_drive_auth_row(username: str) -> Optional[Dict[str, Any]]:
    sql = """
    SELECT
        google_drive_connected,
        google_drive_folder_id,
        google_drive_folder_name,
        google_drive_osm_folder_id,
        google_drive_access_token_encrypted,
        google_drive_refresh_token_encrypted,
        google_drive_token_expiry,
        google_drive_backup_file_id,
        google_drive_backup_file_name
    FROM demo_accounts
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username.strip(),))
            row = cur.fetchone()

    if not row:
        return None

    (
        connected,
        folder_id,
        folder_name,
        osm_folder_id,
        access_token_encrypted,
        refresh_token_encrypted,
        token_expiry,
        backup_file_id,
        backup_file_name,
    ) = row

    return {
        "connected": bool(connected),
        "folder_id": folder_id,
        "folder_name": folder_name,
        "osm_folder_id": osm_folder_id,
        "access_token_encrypted": access_token_encrypted,
        "refresh_token_encrypted": refresh_token_encrypted,
        "token_expiry": token_expiry,
        "backup_file_id": backup_file_id,
        "backup_file_name": backup_file_name,
    }


def _save_refreshed_access_token(
    username: str,
    *,
    access_token: str,
    expires_in: Optional[int],
) -> None:
    access_token_encrypted = encrypt_drive_secret(access_token)

    sql = """
    UPDATE demo_accounts
    SET
        google_drive_access_token_encrypted = %s,
        google_drive_token_expiry = CASE
            WHEN %s IS NULL THEN NULL
            ELSE NOW() + (%s || ' seconds')::interval
        END,
        google_drive_updated_at = NOW()
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    access_token_encrypted,
                    expires_in,
                    expires_in,
                    username.strip(),
                ),
            )
            conn.commit()


def _get_valid_access_token(username: str) -> Dict[str, Any]:
    row = _get_drive_auth_row(username)

    if not row or not row["connected"]:
        raise RuntimeError("Google Drive is not connected.")

    access_token = decrypt_drive_secret(row.get("access_token_encrypted"))
    refresh_token = decrypt_drive_secret(row.get("refresh_token_encrypted"))

    if not access_token:
        raise RuntimeError("Missing Google Drive access token.")

    token_expiry = row.get("token_expiry")

    if token_expiry is None:
        return {
            "access_token": access_token,
            "folder_id": row["folder_id"],
            "backup_file_id": row.get("backup_file_id"),
            "osm_folder_id": row.get("osm_folder_id"),
        }

    now = datetime.now(timezone.utc)

    if token_expiry.tzinfo is None:
        token_expiry = token_expiry.replace(tzinfo=timezone.utc)

    if token_expiry > now + timedelta(minutes=2):
        return {
            "access_token": access_token,
            "folder_id": row["folder_id"],
            "backup_file_id": row.get("backup_file_id"),
            "osm_folder_id": row.get("osm_folder_id"),
        }

    if not refresh_token:
        raise RuntimeError(
            "Google Drive token expired and no refresh token is available."
        )

    cfg = _google_oauth_config()

    response = requests.post(
        "https://oauth2.googleapis.com/token",
        data={
            "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        },
        timeout=30,
    )

    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(
            f"Google token refresh failed: {e}. Response: {response.text}"
        )

    data = response.json()
    new_access_token = data.get("access_token")
    expires_in = data.get("expires_in")

    if not new_access_token:
        raise RuntimeError("Google did not return a refreshed access token.")

    _save_refreshed_access_token(
        username,
        access_token=new_access_token,
        expires_in=expires_in,
    )

    return {
        "access_token": new_access_token,
        "folder_id": row["folder_id"],
        "backup_file_id": row.get("backup_file_id"),
        # Must match the non-refresh return paths above. Omitting this made the
        # post-token-refresh path fall back to the Faust folder, so OSM couldn't
        # find OSM.db after idle and served a fresh DB (false setup wizard).
        "osm_folder_id": row.get("osm_folder_id"),
    }


# ---------------------------------------------------------------------
# DB metadata helpers
# ---------------------------------------------------------------------


def _store_backup_file_id(username: str, file_id: str) -> None:
    sql = """
    UPDATE demo_accounts
    SET
        google_drive_backup_file_id = %s,
        google_drive_backup_file_name = %s,
        google_drive_backup_updated_at = NOW(),
        google_drive_updated_at = NOW()
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (file_id, BACKUP_FILENAME, username.strip()))
            conn.commit()


# ---------------------------------------------------------------------
# Google Drive file helpers
# ---------------------------------------------------------------------


def _escape_drive_query_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _find_existing_backup_file(
    *,
    access_token: str,
    folder_id: str,
) -> Optional[str]:
    safe_name = _escape_drive_query_string(BACKUP_FILENAME)
    safe_folder_id = _escape_drive_query_string(folder_id)

    query = (
        f"name = '{safe_name}' "
        f"and '{safe_folder_id}' in parents "
        f"and trashed = false"
    )

    response = requests.get(
        "https://www.googleapis.com/drive/v3/files",
        headers={"Authorization": f"Bearer {access_token}"},
        params={
            "q": query,
            "fields": "files(id,name)",
            "spaces": "drive",
            "pageSize": 1,
        },
        timeout=30,
    )

    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(
            f"Google Drive backup search failed: {e}. Response: {response.text}"
        )

    files = response.json().get("files", [])
    if not files:
        return None

    return files[0].get("id")


def _update_backup_file(
    *,
    access_token: str,
    file_id: str,
    encrypted_bytes: bytes,
) -> None:
    response = requests.patch(
        f"https://www.googleapis.com/upload/drive/v3/files/{file_id}",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/octet-stream",
        },
        params={"uploadType": "media"},
        data=encrypted_bytes,
        timeout=60,
    )

    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(
            f"Google Drive backup file update failed: {e}. Response: {response.text}"
        )


def _create_backup_file(
    *,
    access_token: str,
    folder_id: str,
    encrypted_bytes: bytes,
) -> str:
    """
    Safer create flow:
    1. Create Drive metadata file inside FAUST folder.
    2. Upload encrypted bytes to that file.

    This avoids multipart edge cases and gives clearer errors.
    """

    metadata_response = requests.post(
        "https://www.googleapis.com/drive/v3/files",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        json={
            "name": BACKUP_FILENAME,
            "parents": [folder_id],
            "mimeType": "application/octet-stream",
        },
        timeout=30,
    )

    try:
        metadata_response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(
            f"Google Drive backup metadata create failed: {e}. "
            f"Response: {metadata_response.text}"
        )

    file_id = metadata_response.json().get("id")

    if not file_id:
        raise RuntimeError("Google Drive did not return backup file id.")

    try:
        _update_backup_file(
            access_token=access_token,
            file_id=file_id,
            encrypted_bytes=encrypted_bytes,
        )
    except Exception:
        # Best-effort cleanup if upload fails after metadata file creation.
        try:
            requests.delete(
                f"https://www.googleapis.com/drive/v3/files/{file_id}",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=20,
            )
        except Exception:
            pass
        raise

    return file_id


# ---------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------


def save_conversation_snapshot_to_drive(
    username: str,
    snapshot: Dict[str, Any],
) -> Dict[str, Any]:
    username = username.strip()

    if not isinstance(snapshot, dict):
        raise ValueError("snapshot must be a JSON object.")

    auth = _get_valid_access_token(username)
    access_token = auth["access_token"]
    folder_id = auth["folder_id"]

    if not folder_id:
        raise RuntimeError("Google Drive folder is missing.")

    encrypted_bytes = _encrypt_snapshot(snapshot)

    file_id = auth.get("backup_file_id")

    if not file_id:
        file_id = _find_existing_backup_file(
            access_token=access_token,
            folder_id=folder_id,
        )

    if file_id:
        _update_backup_file(
            access_token=access_token,
            file_id=file_id,
            encrypted_bytes=encrypted_bytes,
        )
    else:
        file_id = _create_backup_file(
            access_token=access_token,
            folder_id=folder_id,
            encrypted_bytes=encrypted_bytes,
        )

    _store_backup_file_id(username, file_id)

    return {
        "saved": True,
        "file_id": file_id,
        "file_name": BACKUP_FILENAME,
    }


def restore_conversation_snapshot_from_drive(username: str) -> Dict[str, Any]:
    username = username.strip()

    auth = _get_valid_access_token(username)
    access_token = auth["access_token"]
    folder_id = auth["folder_id"]

    if not folder_id:
        raise RuntimeError("Google Drive folder is missing.")

    file_id = auth.get("backup_file_id")

    if not file_id:
        file_id = _find_existing_backup_file(
            access_token=access_token,
            folder_id=folder_id,
        )

        if file_id:
            _store_backup_file_id(username, file_id)

    if not file_id:
        return {
            "restored": False,
            "snapshot": None,
            "reason": "no_backup_file_found",
        }

    response = requests.get(
        f"https://www.googleapis.com/drive/v3/files/{file_id}",
        headers={"Authorization": f"Bearer {access_token}"},
        params={"alt": "media"},
        timeout=60,
    )

    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(
            f"Google Drive backup download failed: {e}. Response: {response.text}"
        )

    snapshot = _decrypt_snapshot(response.content)

    return {
        "restored": True,
        "snapshot": snapshot,
        "file_id": file_id,
        "file_name": BACKUP_FILENAME,
    }