from __future__ import annotations

import base64
import json
import mimetypes
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests
from cryptography.fernet import Fernet

from cloud_db import get_connection

# ---------------------------------------------------------------------
# Crypto helpers
# ---------------------------------------------------------------------


def _get_fernet() -> Fernet:
    """
    Uses FAUST_DRIVE_TOKEN_KEY for both:
    - decrypting stored Google Drive OAuth tokens
    - encrypting/decrypting media payloads saved to Google Drive

    Recommended key generation:
    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    """

    raw_key = os.getenv("FAUST_DRIVE_TOKEN_KEY", "").strip()

    if not raw_key:
        raise RuntimeError("Missing FAUST_DRIVE_TOKEN_KEY.")

    return Fernet(raw_key.encode("utf-8"))


def _encrypt_text(value: str) -> str:
    if value is None:
        value = ""

    return _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def _decrypt_text(value: Optional[str]) -> Optional[str]:
    if not value:
        return None

    return _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")


def _encrypt_json_payload(payload: Dict[str, Any]) -> bytes:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return _get_fernet().encrypt(raw)


def _decrypt_json_payload(encrypted_bytes: bytes) -> Dict[str, Any]:
    raw = _get_fernet().decrypt(encrypted_bytes)
    data = json.loads(raw.decode("utf-8"))

    if not isinstance(data, dict):
        raise ValueError("Encrypted media payload is not a JSON object.")

    return data


# ---------------------------------------------------------------------
# Database / Drive account helpers
# ---------------------------------------------------------------------


def init_drive_media_columns() -> None:
    """
    Adds optional per-account media folder columns.

    The main Drive OAuth columns are initialized by cloud_drive_store.py.
    These columns are only for caching the FAUST/media folder created under
    the account-specific FAUST folder.
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                ALTER TABLE demo_accounts
                ADD COLUMN IF NOT EXISTS google_drive_media_folder_id TEXT;
                """)

            cur.execute("""
                ALTER TABLE demo_accounts
                ADD COLUMN IF NOT EXISTS google_drive_media_folder_name TEXT;
                """)

            cur.execute("""
                ALTER TABLE demo_accounts
                ADD COLUMN IF NOT EXISTS google_drive_media_updated_at TIMESTAMPTZ;
                """)

            conn.commit()


def _get_drive_account(username: str) -> Dict[str, Any]:
    username = (username or "").strip()

    if not username:
        raise ValueError("username is required.")

    sql = """
    SELECT
        username,
        google_drive_connected,
        google_drive_folder_id,
        google_drive_folder_name,
        google_drive_access_token_encrypted,
        google_drive_refresh_token_encrypted,
        google_drive_token_expiry,
        google_drive_media_folder_id,
        google_drive_media_folder_name
    FROM demo_accounts
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username,))
            row = cur.fetchone()

    if not row:
        raise RuntimeError("Demo account not found.")

    keys = [
        "username",
        "google_drive_connected",
        "google_drive_folder_id",
        "google_drive_folder_name",
        "google_drive_access_token_encrypted",
        "google_drive_refresh_token_encrypted",
        "google_drive_token_expiry",
        "google_drive_media_folder_id",
        "google_drive_media_folder_name",
    ]

    account = dict(zip(keys, row))

    if not account.get("google_drive_connected"):
        raise RuntimeError("Google Drive is not connected.")

    if not account.get("google_drive_folder_id"):
        raise RuntimeError("Missing Google Drive folder ID.")

    if not account.get("google_drive_access_token_encrypted"):
        raise RuntimeError("Missing Google Drive access token.")

    return account


def _token_is_still_valid(expiry: Any) -> bool:
    if not expiry:
        return False

    if isinstance(expiry, str):
        try:
            expiry_dt = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        except Exception:
            return False
    elif isinstance(expiry, datetime):
        expiry_dt = expiry
    else:
        return False

    if expiry_dt.tzinfo is None:
        expiry_dt = expiry_dt.replace(tzinfo=timezone.utc)

    now = datetime.now(timezone.utc)

    # Refresh if token expires within 2 minutes.
    return (expiry_dt - now).total_seconds() > 120


def _google_drive_oauth_config() -> Dict[str, str]:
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


def _save_refreshed_access_token(
    username: str,
    access_token: str,
    expires_in: int,
    refresh_token: Optional[str] = None,
) -> None:
    encrypted_access_token = _encrypt_text(access_token)
    encrypted_refresh_token = _encrypt_text(refresh_token) if refresh_token else None

    sql = """
    UPDATE demo_accounts
    SET
        google_drive_access_token_encrypted = %s,
        google_drive_refresh_token_encrypted = COALESCE(%s, google_drive_refresh_token_encrypted),
        google_drive_token_expiry = NOW() + (%s || ' seconds')::interval,
        google_drive_updated_at = NOW()
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    encrypted_access_token,
                    encrypted_refresh_token,
                    int(expires_in or 3600),
                    username,
                ),
            )
            conn.commit()


def _refresh_google_access_token(username: str, refresh_token: str) -> str:
    cfg = _google_drive_oauth_config()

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

    response.raise_for_status()
    data = response.json()

    access_token = data.get("access_token")
    expires_in = int(data.get("expires_in") or 3600)
    new_refresh_token = data.get("refresh_token")

    if not access_token:
        raise RuntimeError("Google token refresh did not return an access token.")

    _save_refreshed_access_token(
        username=username,
        access_token=access_token,
        expires_in=expires_in,
        refresh_token=new_refresh_token,
    )

    return access_token


def _get_valid_drive_access_token(username: str) -> str:
    account = _get_drive_account(username)

    access_token = _decrypt_text(account.get("google_drive_access_token_encrypted"))

    if not access_token:
        raise RuntimeError("Missing Google Drive access token.")

    if _token_is_still_valid(account.get("google_drive_token_expiry")):
        return access_token

    refresh_token = _decrypt_text(account.get("google_drive_refresh_token_encrypted"))

    if not refresh_token:
        raise RuntimeError("Missing Google Drive refresh token.")

    return _refresh_google_access_token(username, refresh_token)


# ---------------------------------------------------------------------
# Google Drive folder / file helpers
# ---------------------------------------------------------------------


def _sanitize_filename_component(value: str, fallback: str = "media") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", (value or "").strip())
    cleaned = cleaned.strip("._-")
    return cleaned[:80] if cleaned else fallback


def _create_drive_folder(
    access_token: str,
    folder_name: str,
    parent_folder_id: Optional[str] = None,
) -> Dict[str, str]:
    metadata: Dict[str, Any] = {
        "name": folder_name,
        "mimeType": "application/vnd.google-apps.folder",
    }

    if parent_folder_id:
        metadata["parents"] = [parent_folder_id]

    response = requests.post(
        "https://www.googleapis.com/drive/v3/files",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        params={
            "fields": "id,name,parents",
        },
        json=metadata,
        timeout=30,
    )

    response.raise_for_status()
    data = response.json()

    folder_id = data.get("id")
    folder_name = data.get("name") or folder_name

    if not folder_id:
        raise RuntimeError("Google Drive folder creation did not return an ID.")

    return {
        "folder_id": folder_id,
        "folder_name": folder_name,
    }


def _save_media_folder_to_db(
    username: str,
    media_folder_id: str,
    media_folder_name: str,
) -> None:
    sql = """
    UPDATE demo_accounts
    SET
        google_drive_media_folder_id = %s,
        google_drive_media_folder_name = %s,
        google_drive_media_updated_at = NOW()
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    media_folder_id,
                    media_folder_name,
                    username,
                ),
            )
            conn.commit()


def _get_or_create_media_folder(username: str, access_token: str) -> Dict[str, str]:
    account = _get_drive_account(username)

    cached_folder_id = account.get("google_drive_media_folder_id")
    cached_folder_name = account.get("google_drive_media_folder_name") or "media"

    if cached_folder_id:
        return {
            "folder_id": cached_folder_id,
            "folder_name": cached_folder_name,
        }

    root_folder_id = account.get("google_drive_folder_id")

    if not root_folder_id:
        raise RuntimeError("Missing Google Drive root folder ID.")

    created = _create_drive_folder(
        access_token=access_token,
        folder_name="media",
        parent_folder_id=root_folder_id,
    )

    _save_media_folder_to_db(
        username=username,
        media_folder_id=created["folder_id"],
        media_folder_name=created["folder_name"],
    )

    return created


def _parse_data_url(
    media_base64: str, fallback_mime_type: Optional[str]
) -> Dict[str, str]:
    value = (media_base64 or "").strip()

    if not value:
        raise ValueError("media_base64 is required.")

    if value.startswith("data:"):
        header, _, data = value.partition(",")

        if not data:
            raise ValueError("Invalid data URL media payload.")

        mime_match = re.match(r"^data:([^;]+);base64$", header.strip(), re.IGNORECASE)
        mime_type = mime_match.group(1) if mime_match else fallback_mime_type

        return {
            "mime_type": mime_type or "application/octet-stream",
            "media_data_url": value,
            "base64_data": data,
        }

    return {
        "mime_type": fallback_mime_type or "application/octet-stream",
        "media_data_url": f"data:{fallback_mime_type or 'application/octet-stream'};base64,{value}",
        "base64_data": value,
    }


def _guess_extension(mime_type: Optional[str], original_filename: Optional[str]) -> str:
    if original_filename and "." in original_filename:
        ext = original_filename.rsplit(".", 1)[-1].strip().lower()
        if ext:
            return ext[:12]

    guessed = mimetypes.guess_extension(mime_type or "") or ".bin"
    return guessed.lstrip(".") or "bin"


def _upload_encrypted_file_to_drive(
    access_token: str,
    folder_id: str,
    drive_file_name: str,
    encrypted_bytes: bytes,
) -> Dict[str, Any]:
    metadata = {
        "name": drive_file_name,
        "parents": [folder_id],
        "mimeType": "application/octet-stream",
    }

    files = {
        "metadata": (
            None,
            json.dumps(metadata),
            "application/json; charset=UTF-8",
        ),
        "file": (
            drive_file_name,
            encrypted_bytes,
            "application/octet-stream",
        ),
    }

    response = requests.post(
        "https://www.googleapis.com/upload/drive/v3/files",
        headers={
            "Authorization": f"Bearer {access_token}",
        },
        params={
            "uploadType": "multipart",
            "fields": "id,name,parents,mimeType,size,createdTime,modifiedTime",
        },
        files=files,
        timeout=60,
    )

    response.raise_for_status()
    return response.json()


def _download_drive_file(access_token: str, drive_file_id: str) -> bytes:
    response = requests.get(
        f"https://www.googleapis.com/drive/v3/files/{drive_file_id}",
        headers={
            "Authorization": f"Bearer {access_token}",
        },
        params={
            "alt": "media",
        },
        timeout=60,
    )

    response.raise_for_status()
    return response.content


# ---------------------------------------------------------------------
# Public service functions
# ---------------------------------------------------------------------


def save_encrypted_media_to_drive(
    username: str,
    *,
    message_id: str,
    turn: int,
    speaker: str,
    media_kind: str,
    original_filename: str = "uploaded_media",
    mime_type: Optional[str] = None,
    caption: str = "",
    media_base64: str,
) -> Dict[str, Any]:
    """
    Save one encrypted media payload into the connected user's Drive.

    Returns fields expected by FaustDemoChat.tsx:
    - drive_file_id
    - drive_file_name
    - drive_folder_id
    - original_filename
    - mime_type
    """

    username = (username or "").strip()

    if not username:
        raise ValueError("username is required.")

    speaker = (speaker or "").strip()

    if speaker not in {"User", "Other Person"}:
        raise ValueError('speaker must be either "User" or "Other Person".')

    media_kind = (media_kind or "").strip().lower()

    if media_kind not in {"image", "video"}:
        raise ValueError('media_kind must be either "image" or "video".')

    clean_message_id = _sanitize_filename_component(message_id, fallback="message")
    clean_original_filename = _sanitize_filename_component(
        original_filename,
        fallback="uploaded_media",
    )

    parsed_media = _parse_data_url(media_base64, fallback_mime_type=mime_type)
    resolved_mime_type = parsed_media["mime_type"]
    extension = _guess_extension(resolved_mime_type, clean_original_filename)

    access_token = _get_valid_drive_access_token(username)
    media_folder = _get_or_create_media_folder(username, access_token)

    payload = {
        "version": "faust_encrypted_media_v1",
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "username": username,
        "message_id": message_id,
        "turn": int(turn),
        "speaker": speaker,
        "media_kind": media_kind,
        "original_filename": original_filename or "uploaded_media",
        "mime_type": resolved_mime_type,
        "caption": caption or "",
        "media_data_url": parsed_media["media_data_url"],
    }

    encrypted_bytes = _encrypt_json_payload(payload)

    drive_file_name = (
        f"turn_{int(turn):04d}_{media_kind}_{clean_message_id}.{extension}.enc.json"
    )

    uploaded = _upload_encrypted_file_to_drive(
        access_token=access_token,
        folder_id=media_folder["folder_id"],
        drive_file_name=drive_file_name,
        encrypted_bytes=encrypted_bytes,
    )

    uploaded_file_id = str(uploaded.get("id") or "").strip()

    if not uploaded_file_id:
        raise RuntimeError(
            "Google Drive media upload completed without returning a file ID."
        )

    return {
        "drive_file_id": uploaded_file_id,
        "drive_file_name": uploaded.get("name", drive_file_name),
        "drive_folder_id": media_folder["folder_id"],
        "drive_folder_name": media_folder["folder_name"],
        "message_id": message_id,
        "turn": int(turn),
        "speaker": speaker,
        "media_kind": media_kind,
        "original_filename": original_filename or "uploaded_media",
        "mime_type": resolved_mime_type,
        "caption": caption or "",
        "encrypted": True,
    }


def restore_encrypted_media_from_drive(
    username: str,
    *,
    drive_file_id: str,
) -> Dict[str, Any]:
    """
    Download and decrypt one encrypted media file from Drive.

    Returns media_data_url so the frontend can restore the image/video preview.
    """

    username = (username or "").strip()
    drive_file_id = (drive_file_id or "").strip()

    if not username:
        raise ValueError("username is required.")

    if not drive_file_id:
        raise ValueError("drive_file_id is required.")

    access_token = _get_valid_drive_access_token(username)
    encrypted_bytes = _download_drive_file(access_token, drive_file_id)
    payload = _decrypt_json_payload(encrypted_bytes)

    if payload.get("version") != "faust_encrypted_media_v1":
        raise ValueError("Unsupported encrypted media payload version.")

    stored_username = str(payload.get("username") or "").strip()

    if stored_username and stored_username != username:
        raise PermissionError(
            "Encrypted media does not belong to the authenticated FAUST account."
        )

    media_data_url = str(payload.get("media_data_url") or "").strip()

    if not media_data_url:
        raise ValueError("Encrypted media payload is missing media_data_url.")

    if not media_data_url.startswith("data:"):
        raise ValueError("Encrypted media payload contains an invalid media data URL.")

    mime_type = str(payload.get("mime_type") or "application/octet-stream").strip()

    return {
        "restored": True,
        "drive_file_id": drive_file_id,
        "media_data_url": media_data_url,
        "metadata": payload,
        "mime_type": mime_type,
        "media_kind": payload.get("media_kind"),
        "original_filename": payload.get("original_filename"),
        "message_id": payload.get("message_id"),
        "turn": payload.get("turn"),
        "speaker": payload.get("speaker"),
        "caption": payload.get("caption", ""),
    }


def delete_encrypted_media_from_drive(
    username: str,
    drive_file_ids: List[str],
) -> Dict[str, Any]:
    """
    Delete encrypted media files from the user's connected Google Drive.

    Used by Clear Chat.

    Behavior:
    - De-duplicates file IDs.
    - Deletes only explicitly referenced media files.
    - Treats 404 as success because the file is already gone.
    - Returns failed_file_ids if any delete request fails.
    """

    username = (username or "").strip()

    if not username:
        raise ValueError("username is required.")

    clean_ids: List[str] = []
    seen = set()

    for file_id in drive_file_ids or []:
        file_id = str(file_id or "").strip()

        if file_id and file_id not in seen:
            clean_ids.append(file_id)
            seen.add(file_id)

    if not clean_ids:
        return {
            "requested": 0,
            "deleted_file_ids": [],
            "failed_file_ids": [],
        }

    access_token = _get_valid_drive_access_token(username)

    deleted_file_ids: List[str] = []
    failed_file_ids: List[Dict[str, Any]] = []

    for file_id in clean_ids:
        try:
            response = requests.delete(
                f"https://www.googleapis.com/drive/v3/files/{file_id}",
                headers={
                    "Authorization": f"Bearer {access_token}",
                },
                timeout=30,
            )

            if response.status_code in {204, 404}:
                deleted_file_ids.append(file_id)
            else:
                failed_file_ids.append(
                    {
                        "drive_file_id": file_id,
                        "status_code": response.status_code,
                        "detail": response.text[:500],
                    }
                )

        except Exception as e:
            failed_file_ids.append(
                {
                    "drive_file_id": file_id,
                    "error": f"{type(e).__name__}: {e}",
                }
            )

    return {
        "requested": len(clean_ids),
        "deleted_file_ids": deleted_file_ids,
        "failed_file_ids": failed_file_ids,
    }
