"""
OSM persistence on the user's own Google Drive.

Each user's OSM SQLite database (``osm.db``) and their uploaded PDFs live in the
same Drive folder created when they connected Drive for FAUST. We pull the db to
a local /tmp path per request, run OSM's normal SQLite code, then push it back --
serialized per user. Reuses the Drive OAuth/token plumbing from
``cloud_drive_backup_service``.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from typing import Dict, Optional

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cloud_drive_backup_service import (
    _get_valid_access_token,
    _escape_drive_query_string,
)
from cloud_drive_store import has_osm_db_record, mark_osm_db_created  # noqa: F401

OSM_DB_FILENAME = "osm.db"
AGENT_PICS_SUBFOLDER = "agent-pics"  # subfolder of the user's OSM Drive folder
_OCTET = "application/octet-stream"
_DRIVE_FOLDER_MIME = "application/vnd.google-apps.folder"

# --- At-rest encryption for the OSM database on the user's Drive ----------
# The db is encrypted with AES-256-GCM before upload and decrypted after
# download. The key is derived per-user (HKDF-SHA256) from the shared
# FAUST_DRIVE_TOKEN_KEY, so one user's key is not another's. Legacy plaintext
# databases (no magic prefix) are read as-is and re-encrypted on next write.
_ENC_MAGIC = b"OSMDBv1\x00"          # 8-byte marker for our encrypted blobs
_HKDF_SALT = b"osm-db-aes256gcm-v1"  # fixed, app-specific HKDF salt
_NONCE_LEN = 12


def _master_ikm() -> bytes:
    raw = os.getenv("FAUST_DRIVE_TOKEN_KEY", "").strip()
    if not raw:
        raise RuntimeError("Missing FAUST_DRIVE_TOKEN_KEY.")
    return raw.encode("utf-8")


def _derive_user_key(username: str) -> bytes:
    norm = (username or "").strip().lower()
    if not norm:
        raise RuntimeError("Cannot derive OSM db key without a username.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=b"osm-db:" + norm.encode("utf-8"),
    )
    return hkdf.derive(_master_ikm())


def _encrypt_db(username: str, plaintext: bytes) -> bytes:
    key = _derive_user_key(username)
    nonce = os.urandom(_NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _ENC_MAGIC)
    return _ENC_MAGIC + nonce + ciphertext


def _decrypt_db(username: str, blob: bytes) -> bytes:
    # Legacy / not-yet-encrypted databases are stored as raw SQLite bytes.
    if not blob.startswith(_ENC_MAGIC):
        return blob
    nonce = blob[len(_ENC_MAGIC) : len(_ENC_MAGIC) + _NONCE_LEN]
    ciphertext = blob[len(_ENC_MAGIC) + _NONCE_LEN :]
    key = _derive_user_key(username)
    return AESGCM(key).decrypt(nonce, ciphertext, _ENC_MAGIC)

_user_locks: Dict[str, asyncio.Lock] = {}


def get_user_lock(username: str) -> asyncio.Lock:
    key = (username or "").strip()
    lock = _user_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _user_locks[key] = lock
    return lock


def _find_file_in_folder(*, access_token: str, folder_id: str, name: str) -> Optional[str]:
    safe_name = _escape_drive_query_string(name)
    safe_folder = _escape_drive_query_string(folder_id)
    query = (
        f"name = '{safe_name}' "
        f"and '{safe_folder}' in parents "
        f"and trashed = false"
    )
    response = requests.get(
        "https://www.googleapis.com/drive/v3/files",
        headers={"Authorization": f"Bearer {access_token}"},
        params={"q": query, "fields": "files(id,name)", "spaces": "drive", "pageSize": 1},
        timeout=30,
    )
    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(f"Drive file search failed: {e}. {response.text}")
    files = response.json().get("files", [])
    return files[0]["id"] if files else None


def _update_file_bytes(*, access_token: str, file_id: str, data: bytes) -> None:
    response = requests.patch(
        f"https://www.googleapis.com/upload/drive/v3/files/{file_id}",
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": _OCTET},
        params={"uploadType": "media"},
        data=data,
        timeout=120,
    )
    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(f"Drive file update failed: {e}. {response.text}")


def _create_file_bytes(*, access_token: str, folder_id: str, name: str, data: bytes) -> str:
    metadata_response = requests.post(
        "https://www.googleapis.com/drive/v3/files",
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
        json={"name": name, "parents": [folder_id], "mimeType": _OCTET},
        timeout=30,
    )
    try:
        metadata_response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(f"Drive file create failed: {e}. {metadata_response.text}")
    file_id = metadata_response.json().get("id")
    if not file_id:
        raise RuntimeError("Drive did not return a file id.")
    try:
        _update_file_bytes(access_token=access_token, file_id=file_id, data=data)
    except Exception:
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


def _download_file_bytes(*, access_token: str, file_id: str) -> bytes:
    response = requests.get(
        f"https://www.googleapis.com/drive/v3/files/{file_id}",
        headers={"Authorization": f"Bearer {access_token}"},
        params={"alt": "media"},
        timeout=120,
    )
    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(f"Drive file download failed: {e}. {response.text}")
    return response.content


def download_osm_db(username: str) -> Optional[bytes]:
    auth = _get_valid_access_token(username)
    access_token = auth["access_token"]
    folder_id = auth.get("osm_folder_id") or auth["folder_id"]
    if not folder_id:
        raise RuntimeError("Google Drive folder is missing.")
    file_id = _find_file_in_folder(access_token=access_token, folder_id=folder_id, name=OSM_DB_FILENAME)
    if not file_id:
        return None
    blob = _download_file_bytes(access_token=access_token, file_id=file_id)
    return _decrypt_db(username, blob)


def upload_osm_db(username: str, db_bytes: bytes) -> str:
    auth = _get_valid_access_token(username)
    access_token = auth["access_token"]
    folder_id = auth.get("osm_folder_id") or auth["folder_id"]
    if not folder_id:
        raise RuntimeError("Google Drive folder is missing.")
    payload = _encrypt_db(username, db_bytes)
    file_id = _find_file_in_folder(access_token=access_token, folder_id=folder_id, name=OSM_DB_FILENAME)
    if file_id:
        _update_file_bytes(access_token=access_token, file_id=file_id, data=payload)
        return file_id
    return _create_file_bytes(access_token=access_token, folder_id=folder_id, name=OSM_DB_FILENAME, data=payload)


def upload_osm_pdf(username: str, document_id: str, pdf_bytes: bytes) -> str:
    auth = _get_valid_access_token(username)
    access_token = auth["access_token"]
    folder_id = auth.get("osm_folder_id") or auth["folder_id"]
    if not folder_id:
        raise RuntimeError("Google Drive folder is missing.")
    name = f"osm_doc_{document_id}.pdf"
    return _create_file_bytes(access_token=access_token, folder_id=folder_id, name=name, data=pdf_bytes)


def download_osm_pdf(username: str, drive_file_id: str) -> bytes:
    auth = _get_valid_access_token(username)
    return _download_file_bytes(access_token=auth["access_token"], file_id=drive_file_id)


def _find_or_create_subfolder(
    *, access_token: str, parent_folder_id: str, name: str
) -> str:
    """Return the id of the named subfolder under parent_folder_id, creating it
    if it doesn't exist yet."""
    safe_name = _escape_drive_query_string(name)
    safe_parent = _escape_drive_query_string(parent_folder_id)
    query = (
        f"name = '{safe_name}' "
        f"and '{safe_parent}' in parents "
        f"and mimeType = '{_DRIVE_FOLDER_MIME}' "
        f"and trashed = false"
    )
    response = requests.get(
        "https://www.googleapis.com/drive/v3/files",
        headers={"Authorization": f"Bearer {access_token}"},
        params={"q": query, "fields": "files(id)", "spaces": "drive", "pageSize": 1},
        timeout=30,
    )
    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(f"Drive subfolder search failed: {e}. {response.text}")
    files = response.json().get("files", [])
    if files:
        return files[0]["id"]

    create_response = requests.post(
        "https://www.googleapis.com/drive/v3/files",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        json={"name": name, "parents": [parent_folder_id], "mimeType": _DRIVE_FOLDER_MIME},
        timeout=30,
    )
    try:
        create_response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(f"Drive subfolder create failed: {e}. {create_response.text}")
    folder_id = create_response.json().get("id")
    if not folder_id:
        raise RuntimeError("Drive did not return a subfolder id.")
    return folder_id


def _agent_pics_folder(username: str) -> tuple[str, str]:
    """Resolve (access_token, agent-pics subfolder id) for this user, creating the
    subfolder under their OSM Drive folder on first use."""
    auth = _get_valid_access_token(username)
    access_token = auth["access_token"]
    osm_folder_id = auth.get("osm_folder_id") or auth["folder_id"]
    if not osm_folder_id:
        raise RuntimeError("Google Drive folder is missing.")
    subfolder_id = _find_or_create_subfolder(
        access_token=access_token,
        parent_folder_id=osm_folder_id,
        name=AGENT_PICS_SUBFOLDER,
    )
    return access_token, subfolder_id


def upload_agent_pic(username: str, agent_id: str, image_bytes: bytes) -> str:
    """Store an agent's (already-sanitized webp) picture in the user's agent-pics
    subfolder and return its new Drive file id. Each call creates a fresh file
    (unique name), so the returned id doubles as an immutable cache-busting
    version — the caller deletes the previous file."""
    access_token, folder_id = _agent_pics_folder(username)
    name = f"agent_{agent_id}_{uuid.uuid4().hex}.webp"
    return _create_file_bytes(
        access_token=access_token, folder_id=folder_id, name=name, data=image_bytes
    )


def download_agent_pic(username: str, drive_file_id: str) -> bytes:
    """Fetch an agent picture's raw bytes from the user's Drive by file id."""
    auth = _get_valid_access_token(username)
    return _download_file_bytes(access_token=auth["access_token"], file_id=drive_file_id)


def delete_osm_file(username: str, drive_file_id: str) -> None:
    auth = _get_valid_access_token(username)
    try:
        requests.delete(
            f"https://www.googleapis.com/drive/v3/files/{drive_file_id}",
            headers={"Authorization": f"Bearer {auth['access_token']}"},
            timeout=30,
        )
    except Exception:
        pass
