from __future__ import annotations

import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import requests
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from psycopg.types.json import Json

from avatar_service import delete_avatar
from cloud_db import delete_demo_account, get_connection, get_demo_account, get_user_id
from cloud_drive_crypto import decrypt_drive_secret, encrypt_drive_secret


def init_drive_columns() -> None:
    """
    Adds Google Drive connection fields to demo_accounts.

    V1 stores only connection status and folder metadata.
    OAuth token storage comes later.
    """

    sql = """
    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_connected BOOLEAN NOT NULL DEFAULT FALSE;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_folder_id TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_folder_name TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_osm_folder_id TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_account_email TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_connected_at TIMESTAMPTZ;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_updated_at TIMESTAMPTZ;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()


def get_drive_status(username: str) -> Dict[str, Any]:
    username = username.strip()

    sql = """
    SELECT
        google_drive_connected,
        google_drive_folder_id,
        google_drive_folder_name,
        google_drive_account_email,
        google_drive_connected_at,
        google_drive_updated_at
    FROM demo_accounts
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username,))
            row = cur.fetchone()

    if not row:
        return {
            "connected": False,
            "folder_id": None,
            "folder_name": None,
            "google_account_email": None,
            "connected_at": None,
            "updated_at": None,
        }

    return _drive_row_to_dict(row)


def mark_drive_disconnected(username: str) -> Dict[str, Any]:
    username = username.strip()

    sql = """
    UPDATE demo_accounts
    SET
        google_drive_connected = FALSE,
        google_drive_folder_id = NULL,
        google_drive_folder_name = NULL,
        google_drive_osm_folder_id = NULL,
        google_drive_account_email = NULL,
        google_drive_connected_at = NULL,
        google_drive_updated_at = NOW(),
        google_drive_access_token_encrypted = NULL,
        google_drive_refresh_token_encrypted = NULL,
        google_drive_token_expiry = NULL,
        google_drive_scope = NULL,
        google_drive_oauth_state = NULL,
        google_drive_oauth_state_created_at = NULL,
        google_drive_osm_db_created = FALSE,
        google_drive_backup_file_id = NULL,
        google_drive_backup_file_name = NULL,
        google_drive_backup_updated_at = NULL,
        google_drive_media_folder_id = NULL,
        google_drive_media_folder_name = NULL,
        google_drive_media_updated_at = NULL
    WHERE username = %s
    RETURNING
        google_drive_connected,
        google_drive_folder_id,
        google_drive_folder_name,
        google_drive_account_email,
        google_drive_connected_at,
        google_drive_updated_at;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username,))
            row = cur.fetchone()
            conn.commit()

    return _drive_row_to_dict(row)


def _drive_row_to_dict(row) -> Dict[str, Any]:
    if row is None:
        return {
            "connected": False,
            "folder_id": None,
            "folder_name": None,
            "google_account_email": None,
            "connected_at": None,
            "updated_at": None,
        }

    connected, folder_id, folder_name, email, connected_at, updated_at = row

    return {
        "connected": bool(connected),
        "folder_id": folder_id,
        "folder_name": folder_name,
        "google_account_email": email,
        "connected_at": str(connected_at) if connected_at else None,
        "updated_at": str(updated_at) if updated_at else None,
    }


def init_drive_oauth_columns() -> None:
    sql = """
    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_refresh_token_encrypted TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_access_token_encrypted TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_token_expiry TIMESTAMPTZ;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_scope TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_oauth_state TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_oauth_state_created_at TIMESTAMPTZ;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_drive_osm_db_created BOOLEAN NOT NULL DEFAULT FALSE;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()


def has_osm_db_record(username: str) -> bool:
    """True once we've ever confirmed or created this user's OSM database. Lets
    callers tell a genuinely-new user (no DB yet) apart from a lookup that
    *should* have found data, so a transient miss never overwrites real data."""
    sql = """
    SELECT google_drive_osm_db_created
    FROM demo_accounts
    WHERE username = %s;
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username.strip(),))
            row = cur.fetchone()
    return bool(row and row[0])


def mark_osm_db_created(username: str) -> None:
    """Record that this user has an OSM database. Idempotent: only writes the
    first time (false -> true)."""
    sql = """
    UPDATE demo_accounts
    SET google_drive_osm_db_created = TRUE
    WHERE username = %s
      AND google_drive_osm_db_created IS NOT TRUE;
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username.strip(),))
            conn.commit()


def create_drive_oauth_state(username: str) -> str:
    username = username.strip()
    state = secrets.token_urlsafe(32)

    sql = """
    UPDATE demo_accounts
    SET
        google_drive_oauth_state = %s,
        google_drive_oauth_state_created_at = NOW(),
        google_drive_updated_at = NOW()
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (state, username))
            conn.commit()

    return state


def get_username_by_drive_oauth_state(state: str) -> str | None:
    sql = """
    SELECT username
    FROM demo_accounts
    WHERE google_drive_oauth_state = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (state,))
            row = cur.fetchone()

    if not row:
        return None

    return row[0]


def mark_drive_connected_oauth(
    username: str,
    *,
    folder_id: str,
    folder_name: str,
    osm_folder_id: str | None = None,
    google_account_email: str | None,
    access_token: str | None,
    refresh_token: str | None,
    expires_in: int | None,
    scope: str | None,
) -> Dict[str, Any]:
    username = username.strip()

    access_token_encrypted = encrypt_drive_secret(access_token)
    refresh_token_encrypted = encrypt_drive_secret(refresh_token)

    sql = """
    UPDATE demo_accounts
    SET
        google_drive_connected = TRUE,
        google_drive_folder_id = %s,
        google_drive_folder_name = %s,
        google_drive_osm_folder_id = %s,
        google_drive_account_email = %s,
        google_drive_access_token_encrypted = %s,
        google_drive_refresh_token_encrypted = %s,
        google_drive_token_expiry = CASE
            WHEN %s IS NULL THEN NULL
            ELSE NOW() + (%s || ' seconds')::interval
        END,
        google_drive_scope = %s,
        google_drive_oauth_state = NULL,
        google_drive_oauth_state_created_at = NULL,
        google_drive_connected_at = COALESCE(google_drive_connected_at, NOW()),
        google_drive_updated_at = NOW(),
        google_drive_osm_db_created = FALSE,
        google_drive_backup_file_id = NULL,
        google_drive_backup_file_name = NULL,
        google_drive_backup_updated_at = NULL,
        google_drive_media_folder_id = NULL,
        google_drive_media_folder_name = NULL,
        google_drive_media_updated_at = NULL
    WHERE username = %s
    RETURNING
        google_drive_connected,
        google_drive_folder_id,
        google_drive_folder_name,
        google_drive_account_email,
        google_drive_connected_at,
        google_drive_updated_at;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    folder_id,
                    folder_name,
                    osm_folder_id,
                    google_account_email,
                    access_token_encrypted,
                    refresh_token_encrypted,
                    expires_in,
                    expires_in,
                    scope,
                    username,
                ),
            )
            row = cur.fetchone()
            conn.commit()

    return _drive_row_to_dict(row)


# ---------------------------------------------------------------------
# Account deletion Drive cleanup
# ---------------------------------------------------------------------


class AccountDeleteRequest(BaseModel):
    demo_user_id: str


def _frontend_shared_secret() -> str:
    secret = os.getenv("FAUST_FRONTEND_SHARED_SECRET", "").strip()
    if not secret:
        raise RuntimeError("Missing FAUST_FRONTEND_SHARED_SECRET on backend.")
    return secret


def _require_frontend_secret(secret: str | None) -> None:
    expected = _frontend_shared_secret()
    if not secret or secret != expected:
        raise HTTPException(status_code=403, detail="Invalid frontend shared secret.")


def _google_oauth_config() -> Dict[str, str]:
    client_id = os.getenv("GOOGLE_DRIVE_CLIENT_ID", "").strip()
    client_secret = os.getenv("GOOGLE_DRIVE_CLIENT_SECRET", "").strip()

    if not client_id:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_ID.")
    if not client_secret:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_SECRET.")

    return {"client_id": client_id, "client_secret": client_secret}


def _get_drive_cleanup_row(username: str) -> Optional[Dict[str, Any]]:
    sql = """
    SELECT
        google_drive_connected,
        google_drive_folder_id,
        google_drive_osm_folder_id,
        google_drive_access_token_encrypted,
        google_drive_refresh_token_encrypted,
        google_drive_token_expiry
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
        osm_folder_id,
        access_token_encrypted,
        refresh_token_encrypted,
        token_expiry,
    ) = row

    return {
        "connected": bool(connected),
        "folder_id": folder_id,
        "osm_folder_id": osm_folder_id,
        "access_token_encrypted": access_token_encrypted,
        "refresh_token_encrypted": refresh_token_encrypted,
        "token_expiry": token_expiry,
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


def _get_valid_cleanup_access_token(username: str, row: Dict[str, Any]) -> str:
    access_token = decrypt_drive_secret(row.get("access_token_encrypted"))
    refresh_token = decrypt_drive_secret(row.get("refresh_token_encrypted"))

    if not access_token:
        raise RuntimeError("Missing Google Drive access token.")

    token_expiry = row.get("token_expiry")
    if token_expiry is None:
        return access_token

    now = datetime.now(timezone.utc)
    if token_expiry.tzinfo is None:
        token_expiry = token_expiry.replace(tzinfo=timezone.utc)

    if token_expiry > now + timedelta(minutes=2):
        return access_token

    if not refresh_token:
        raise RuntimeError("Google Drive token expired and no refresh token is available.")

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

    return new_access_token


def _get_drive_parents(access_token: str, file_id: str) -> list[str]:
    response = requests.get(
        f"https://www.googleapis.com/drive/v3/files/{file_id}",
        headers={"Authorization": f"Bearer {access_token}"},
        params={"fields": "id,parents,trashed"},
        timeout=30,
    )

    if response.status_code == 404:
        return []

    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(
            f"Google Drive folder lookup failed: {e}. Response: {response.text}"
        )

    data = response.json()
    return [parent for parent in data.get("parents", []) if parent]


def _delete_drive_file(access_token: str, file_id: str) -> Dict[str, str]:
    response = requests.delete(
        f"https://www.googleapis.com/drive/v3/files/{file_id}",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=30,
    )

    if response.status_code == 404:
        return {"file_id": file_id, "status": "already_missing"}

    try:
        response.raise_for_status()
    except requests.HTTPError as e:
        raise RuntimeError(
            f"Google Drive folder delete failed for {file_id}: {e}. Response: {response.text}"
        )

    return {"file_id": file_id, "status": "deleted"}


def delete_connected_drive_folders(username: str) -> Dict[str, Any]:
    """Delete the user's connected ConvoSatya Drive data before account deletion.

    The backend stores the Faust and OSM subfolder ids. For newer Drive links they
    live under a ConvoSatya parent folder, so this also attempts to discover and
    delete that parent after the product subfolders are gone.
    """

    username = username.strip()
    row = _get_drive_cleanup_row(username)

    if not row:
        return {"skipped": True, "reason": "account_not_found", "deleted": []}

    if not row.get("connected"):
        return {"skipped": True, "reason": "drive_not_connected", "deleted": []}

    access_token = _get_valid_cleanup_access_token(username, row)
    folder_ids = [row.get("osm_folder_id"), row.get("folder_id")]
    folder_ids = [folder_id for folder_id in folder_ids if folder_id]

    parent_ids: list[str] = []
    for folder_id in folder_ids:
        for parent_id in _get_drive_parents(access_token, folder_id):
            if parent_id not in folder_ids and parent_id not in parent_ids:
                parent_ids.append(parent_id)

    ordered_ids: list[str] = []
    for folder_id in [*folder_ids, *parent_ids]:
        if folder_id and folder_id not in ordered_ids:
            ordered_ids.append(folder_id)

    deleted = [_delete_drive_file(access_token, folder_id) for folder_id in ordered_ids]

    return {
        "skipped": False,
        "deleted": deleted,
    }


def _register_account_deletion_route(app: FastAPI) -> None:
    if getattr(app, "_convosatya_account_delete_route", False):
        return

    @app.post("/account/delete")
    def account_delete(
        req: AccountDeleteRequest,
        x_faust_frontend_secret: Optional[str] = Header(default=None),
    ):
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        if not username:
            raise HTTPException(status_code=400, detail="Missing demo_user_id.")

        account = get_demo_account(username)
        if not account:
            raise HTTPException(status_code=404, detail="Account not found.")

        try:
            drive_cleanup = delete_connected_drive_folders(username)
        except Exception as e:
            raise HTTPException(
                status_code=502,
                detail=(
                    "Drive cleanup failed, so the account was not deleted. "
                    f"{type(e).__name__}: {e}"
                ),
            )

        user_id = get_user_id(username)
        deleted = delete_demo_account(username)
        if not deleted:
            raise HTTPException(status_code=404, detail="Account not found.")

        avatar_deleted = False
        if user_id:
            try:
                delete_avatar(user_id)
                avatar_deleted = True
            except Exception:
                avatar_deleted = False

        return {
            "ok": True,
            "deleted_username": username,
            "drive_cleanup": drive_cleanup,
            "avatar_deleted": avatar_deleted,
        }

    setattr(app, "_convosatya_account_delete_route", True)


def _install_account_deletion_route_hook() -> None:
    """Register /account/delete without needing to modify api_app.py.

    api_app imports this module before constructing the FastAPI app, so the hook
    attaches the route when the FaustCloud app instance is created.
    """

    if getattr(FastAPI, "_convosatya_account_delete_hook", False):
        return

    original_init = FastAPI.__init__

    def patched_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        if getattr(self, "title", "") == "FaustCloud Demo API":
            _register_account_deletion_route(self)

    FastAPI.__init__ = patched_init
    setattr(FastAPI, "_convosatya_account_delete_hook", True)


_install_account_deletion_route_hook()
