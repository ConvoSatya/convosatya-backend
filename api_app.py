from __future__ import annotations

import hashlib
import base64
import hmac
import io
import json
import os
import time
from typing import Any, Dict, Optional

from dotenv import load_dotenv

load_dotenv()

import logging

logger = logging.getLogger("faust.drive")

from fastapi import (
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    UploadFile,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

import urllib.parse
import requests

from cloud_db import (
    authenticate_demo_account,
    email_exists,
    normalize_email,
    init_cloud_db_schema,
    resolve_or_link_google,
    suggest_username,
    create_google_account,
    update_account_profile,
    init_global_auth_columns,
    init_pending_registrations,
    create_pending_registration,
    verify_pending_registration,
    resend_pending_code,
    list_demo_accounts_page,
    get_admin_account_stats,
    get_demo_account,
    build_usage_from_account,
    update_usage_from_result,
    update_account_limits,
    reset_account_usage,
    delete_demo_account,
    change_account_password,
    get_user_id,
    set_avatar,
    clear_avatar,
    init_password_reset_requests,
    create_password_reset_request,
    complete_password_reset,
)

from cloud_demo_adapter import (
    run_demo_turn,
    build_default_usage,
)

from cloud_state_crypto import encrypt_state, decrypt_state

from email_service import (
    send_verification_email,
    send_password_reset_email,
)

from avatar_service import upload_avatar, delete_avatar, store_from_url

from report_service import (
    generate_report_from_state,
    generate_report_package_from_state,
)

from media_analyzer import MediaAnalyzer

from cloud_drive_store import (
    init_drive_columns,
    init_drive_oauth_columns,
    get_drive_status,
    mark_drive_disconnected,
    create_drive_oauth_state,
    get_username_by_drive_oauth_state,
    mark_drive_connected_oauth,
)

from cloud_drive_backup_service import (
    init_drive_backup_columns,
    save_conversation_snapshot_to_drive,
    restore_conversation_snapshot_from_drive,
)

from cloud_drive_media_service import (
    init_drive_media_columns,
    save_encrypted_media_to_drive,
    restore_encrypted_media_from_drive,
    delete_encrypted_media_from_drive,
)

app = FastAPI(title="FaustCloud Demo API")

auth_logger = logging.getLogger("convosatya.auth")


@app.on_event("startup")
def startup_init_drive_columns():
    init_cloud_db_schema()
    init_global_auth_columns()
    init_pending_registrations()
    init_password_reset_requests()
    init_drive_columns()
    init_drive_oauth_columns()
    init_drive_backup_columns()
    init_drive_media_columns()


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten later to your website domain
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Mount the ported OSM backend under /osm. Each user's OSM data lives in
# their own Google Drive (see osm_api.py / osm_drive.py).
from osm_api import router as osm_router, media_router as osm_media_router

app.include_router(osm_router, prefix="/osm")
# Binary media (agent pictures) served straight from the user's Drive, without
# the per-request OSM-db pull/push that `osm_router` does — these are frequent
# <img> requests. Mounted under the same /osm prefix.
app.include_router(osm_media_router, prefix="/osm")


# ---------------------------------------------------------------------
# Security helpers
# ---------------------------------------------------------------------


def _require_frontend_secret(secret: str | None) -> None:
    expected = os.getenv("FAUST_FRONTEND_SHARED_SECRET", "").strip()

    if not expected:
        raise HTTPException(
            status_code=500,
            detail="Missing FAUST_FRONTEND_SHARED_SECRET on backend.",
        )

    if not secret or secret != expected:
        raise HTTPException(
            status_code=403,
            detail="Invalid frontend shared secret.",
        )


def _require_admin_key(admin_key: str | None) -> None:
    expected = os.getenv("FAUST_ADMIN_API_KEY", "").strip()

    if not expected:
        raise HTTPException(
            status_code=500,
            detail="Missing FAUST_ADMIN_API_KEY on backend.",
        )

    if not admin_key or admin_key != expected:
        raise HTTPException(
            status_code=403,
            detail="Invalid admin API key.",
        )


def _require_active_demo_account(username: str) -> Dict[str, Any]:
    username = (username or "").strip()

    if not username:
        raise HTTPException(status_code=400, detail="Missing demo_user_id.")

    account = get_demo_account(username)

    if not account:
        raise HTTPException(status_code=403, detail="Demo account not found.")

    if not account.get("active", False):
        raise HTTPException(status_code=403, detail="Demo account is inactive.")

    return account


# ---------------------------------------------------------------------
# Drive helpers
# ---------------------------------------------------------------------


def _google_drive_oauth_config() -> Dict[str, str]:
    client_id = os.getenv("GOOGLE_DRIVE_CLIENT_ID", "").strip()
    client_secret = os.getenv("GOOGLE_DRIVE_CLIENT_SECRET", "").strip()
    redirect_uri = os.getenv("GOOGLE_DRIVE_REDIRECT_URI", "").strip()

    if not client_id:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_ID.")
    if not client_secret:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_SECRET.")
    if not redirect_uri:
        raise RuntimeError("Missing GOOGLE_DRIVE_REDIRECT_URI.")

    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
    }


def _build_user_drive_folder_name(username: str) -> str:
    """
    Build a non-readable, stable, per-demo-account Google Drive folder name.

    Why:
    - Same Google account can connect multiple Faust demo accounts.
    - A shared folder name like "FAUST" causes account collisions.
    - We do not want to expose the demo username in Google Drive.
    - A salted hash gives stable uniqueness without revealing the username.
    """

    salt = os.getenv("FAUST_DRIVE_FOLDER_SALT", "").strip()

    if not salt:
        raise RuntimeError("Missing FAUST_DRIVE_FOLDER_SALT.")

    normalized_username = (username or "").strip().lower()

    if not normalized_username:
        raise RuntimeError("Cannot build Drive folder name without username.")

    raw = f"{salt}:{normalized_username}".encode("utf-8")
    short_hash = hashlib.sha256(raw).hexdigest()[:12]

    return f"FAUST_{short_hash}"

def _pending_secret() -> bytes:
    secret = os.getenv("FAUST_FRONTEND_SHARED_SECRET", "").strip()
    if not secret:
        raise RuntimeError("Missing FAUST_FRONTEND_SHARED_SECRET.")
    return secret.encode()


def _sign_pending_google(payload: Dict[str, Any]) -> str:
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    sig = hmac.new(_pending_secret(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def _verify_pending_google(token: str) -> Dict[str, Any]:
    try:
        body, sig = token.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid sign-up token.")
    expected = hmac.new(_pending_secret(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status_code=400, detail="Invalid sign-up token.")
    try:
        data = json.loads(base64.urlsafe_b64decode(body.encode()).decode())
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid sign-up token.")
    if float(data.get("exp", 0)) < time.time():
        raise HTTPException(status_code=400, detail="Sign-up session expired. Please start again.")
    return data


def _google_auth_oauth_config() -> Dict[str, str]:
    """Google OAuth client for identity sign-in. Reuses the Drive client id/
    secret but a dedicated auth redirect URI."""
    client_id = os.getenv("GOOGLE_DRIVE_CLIENT_ID", "").strip()
    client_secret = os.getenv("GOOGLE_DRIVE_CLIENT_SECRET", "").strip()
    redirect_uri = os.getenv("GOOGLE_AUTH_REDIRECT_URI", "").strip()
    if not client_id:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_ID.")
    if not client_secret:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_SECRET.")
    if not redirect_uri:
        raise RuntimeError("Missing GOOGLE_AUTH_REDIRECT_URI.")
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
    }


def _google_auth_client_id() -> str:
    """Client id used to verify Google Identity Services ID tokens. Same OAuth
    client as the Drive/redirect flow; only the id is needed here (no secret or
    redirect URI), so this stays usable even if those are unset."""
    client_id = os.getenv("GOOGLE_DRIVE_CLIENT_ID", "").strip()
    if not client_id:
        raise RuntimeError("Missing GOOGLE_DRIVE_CLIENT_ID.")
    return client_id


_GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
_GOOGLE_ISSUERS = {"accounts.google.com", "https://accounts.google.com"}
_google_jwks_client = None


def _get_google_jwks_client():
    """Lazy, cached PyJWKClient for Google's signing keys (keys are cached and
    refreshed by the client, so we don't refetch on every sign-in)."""
    global _google_jwks_client
    if _google_jwks_client is None:
        from jwt import PyJWKClient

        _google_jwks_client = PyJWKClient(_GOOGLE_JWKS_URL)
    return _google_jwks_client


def _verify_google_id_token(credential: str) -> Dict[str, Any]:
    """Verify a Google Identity Services ID token (JWT) locally: RS256 signature
    against Google's JWKS, audience == our client id, issuer is Google, not
    expired. Returns the decoded claims (sub, email, given_name, ...)."""
    import jwt as _jwt

    client_id = _google_auth_client_id()
    if not credential or not isinstance(credential, str):
        raise HTTPException(status_code=400, detail="Missing Google credential.")
    try:
        signing_key = _get_google_jwks_client().get_signing_key_from_jwt(credential)
        claims = _jwt.decode(
            credential,
            signing_key.key,
            algorithms=["RS256"],
            audience=client_id,
            options={"require": ["exp", "iat", "aud", "iss", "sub"]},
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid Google credential.")
    if claims.get("iss") not in _GOOGLE_ISSUERS:
        raise HTTPException(status_code=400, detail="Invalid Google credential issuer.")
    if not claims.get("sub"):
        raise HTTPException(status_code=400, detail="Google credential missing subject.")
    return claims


def _create_drive_folder(
    access_token: str,
    folder_name: str = "ConvoSatya",
    parent_id: Optional[str] = None,
) -> Dict[str, str]:
    metadata = {
        "name": folder_name,
        "mimeType": "application/vnd.google-apps.folder",
    }
    if parent_id:
        metadata["parents"] = [parent_id]
    response = requests.post(
        "https://www.googleapis.com/drive/v3/files",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        json=metadata,
        timeout=30,
    )
    response.raise_for_status()

    data = response.json()

    return {
        "folder_id": data.get("id", ""),
        "folder_name": data.get("name", folder_name),
    }


def _maybe_capture_google_avatar(
    username: str, picture_url: Optional[str], account: Optional[Dict[str, Any]]
) -> None:
    """Best-effort: store a Google profile photo as the user's avatar. Skips if
    they uploaded their own, or already have one stored (so we don't re-fetch on
    every login). Never raises, so it can't break sign-in."""
    try:
        if not username or not picture_url:
            return
        acc = account or {}
        if acc.get("avatar_source") == "uploaded":
            return
        if acc.get("avatar_url"):
            return
        user_id = get_user_id(username)
        if not user_id:
            return
        stored = store_from_url(user_id, picture_url)
        if stored:
            set_avatar(username, avatar_url=stored, avatar_source="google")
    except Exception:
        pass


def _get_google_user_email(access_token: str) -> Optional[str]:
    try:
        response = requests.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=20,
        )
        response.raise_for_status()
        data = response.json()
        return data.get("email")
    except Exception:
        return None


# ---------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------


class AnalyzeTurnRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    message: Dict[str, Any]
    encrypted_state_token: Optional[str] = None
    usage: Optional[Dict[str, Any]] = None
    language: str = "English"


class AnalyzeMediaRequest(BaseModel):
    speaker: str = "Other Person"
    caption: str = ""
    media_kind: str = "image"
    filename: str = "uploaded_media.png"

    image_base64: Optional[str] = None
    frames_base64: Optional[list[str]] = None


class AnalyzeMediaTurnRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    encrypted_state_token: Optional[str] = None
    turn: Optional[int] = None
    speaker: str = "Other Person"
    caption: str = ""
    media_kind: str = "image"
    filename: str = "uploaded_media.png"
    language: str = "English"

    image_base64: Optional[str] = None
    frames_base64: Optional[list[str]] = None

    # Canonical media/report fields.
    # These fields are stored into the backend encrypted state so report generation
    # can later restore image/video evidence from Google Drive using only
    # drive_media_file_id.
    message_id: Optional[str] = None
    drive_media_file_id: Optional[str] = None
    drive_media_file_name: Optional[str] = None
    drive_media_folder_id: Optional[str] = None
    original_filename: Optional[str] = None
    media_mime_type: Optional[str] = None


class EmailStatusRequest(BaseModel):
    email: str


class BackendLoginRequest(BaseModel):
    username: str
    password: str


class PasswordResetStartRequest(BaseModel):
    email: str


class PasswordResetCompleteRequest(BaseModel):
    email: str
    code: str
    new_password: str


class RegisterStartRequest(BaseModel):
    username: str
    password: str
    email: str
    display_name: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    date_of_birth: Optional[str] = None
    accepted_terms: bool = False
    wishlist_faust: bool = False


class RegisterVerifyRequest(BaseModel):
    pending_id: str
    code: str


class RegisterResendRequest(BaseModel):
    pending_id: str


class GoogleAuthStartRequest(BaseModel):
    state: str


class GoogleAuthExchangeRequest(BaseModel):
    code: str


class GoogleIdTokenRequest(BaseModel):
    credential: str


class GoogleAuthCompleteRequest(BaseModel):
    pending_token: str
    username: str
    date_of_birth: Optional[str] = None
    accepted_terms: bool = False
    wishlist_faust: bool = False


class AccountUpdateRequest(BaseModel):
    current_username: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    new_username: Optional[str] = None


class AccountPasswordChangeRequest(BaseModel):
    current_username: str
    current_password: str
    new_password: str


class AvatarDeleteRequest(BaseModel):
    demo_user_id: Optional[str] = None

class UpdateAccountRequest(BaseModel):
    active: Optional[bool] = None
    faust_access: Optional[bool] = None
    messages_limit: Optional[int] = None
    verifier_credits_limit: Optional[int] = None
    url_checks_limit: Optional[int] = None
    contact_checks_limit: Optional[int] = None
    notes: Optional[str] = None


class GenerateReportRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    encrypted_state_token: Optional[str] = None
    user_location: str = ""
    incident_status: str = ""
    additional_details: str = ""
    edited_report: Optional[Dict[str, Any]] = None


class DriveStatusRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"


class DriveDevConnectRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    folder_id: str = "dev-placeholder-folder"
    folder_name: str = "FAUST"
    google_account_email: Optional[str] = None


class DriveDisconnectRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"


class DriveOAuthStartRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"


class DriveOAuthCallbackRequest(BaseModel):
    code: str
    state: str


class DriveBackupSaveRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    snapshot: Dict[str, Any]


class DriveBackupRestoreRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"


class DriveMediaSaveRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    message_id: str
    turn: int
    speaker: str
    media_kind: str
    original_filename: str = "uploaded_media"
    mime_type: Optional[str] = None
    caption: str = ""
    media_base64: str


class DriveMediaRestoreRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    drive_file_id: str


class DriveMediaDeleteRequest(BaseModel):
    demo_user_id: Optional[str] = "stakeholder_demo"
    drive_file_ids: list[str]


# ---------------------------------------------------------------------
# Health / default usage
# ---------------------------------------------------------------------


@app.get("/")
def root():
    return {
        "ok": True,
        "service": "FaustCloud Demo API",
        "mode": "encrypted-state-token",
    }


@app.get("/default-usage")
def default_usage():
    return build_default_usage()


# ---------------------------------------------------------------------
# Demo analysis endpoint
# ---------------------------------------------------------------------


@app.post("/analyze-turn")
def analyze_turn(
    req: AnalyzeTurnRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        account = _require_active_demo_account(username)

        server_usage = build_usage_from_account(account)
        decrypted_state = decrypt_state(req.encrypted_state_token)

        result = run_demo_turn(
            message=req.message,
            state=decrypted_state,
            usage=server_usage,
            language=req.language,
            output_dir="frontend_output",
        )

        updated_account = update_usage_from_result(username, result["usage"])
        safe_usage = build_usage_from_account(updated_account)

        encrypted_state_token = encrypt_state(result["state"])

        investigator_summary = (
            result.get("state", {}).get("investigator_state", {}).get("summary", {})
            or {}
        )

        scam_status = investigator_summary.get("scam_status", "unclear")

        safe_response = {
            "ok": result.get("ok", True),
            "encrypted_state_token": encrypted_state_token,
            "usage": safe_usage,
            "progress": result.get("progress"),
            "alert": result.get("alert"),
            "scam_status": scam_status,
        }

        if "error" in result:
            safe_response["error"] = result["error"]

        return safe_response

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e),
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {type(e).__name__}: {e}",
        )


# ---------------------------------------------------------------------
# Media analysis endpoints
# ---------------------------------------------------------------------


@app.post("/media/analyze")
def analyze_media(
    req: AnalyzeMediaRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """
    Analyze uploaded image/video media into neutral structured information.

    This endpoint does not decide the FAUST workflow. It only returns:
    - media_content
    - extraction_result
    - turn_text

    The orchestrator is responsible for deciding whether SMD/verifier/extractor
    runs after the media is converted into a normalized conversation turn.
    """

    try:
        _require_frontend_secret(x_faust_frontend_secret)

        speaker = (req.speaker or "").strip()
        if speaker not in {"User", "Other Person"}:
            raise HTTPException(
                status_code=400,
                detail='speaker must be either "User" or "Other Person".',
            )

        media_kind = (req.media_kind or "image").strip().lower()
        if media_kind not in {"image", "video"}:
            raise HTTPException(
                status_code=400,
                detail='media_kind must be either "image" or "video".',
            )

        analyzer = MediaAnalyzer()

        result = analyzer.analyze_media_base64(
            caption=req.caption,
            speaker=speaker,
            media_kind=media_kind,
            filename=req.filename,
            image_base64=req.image_base64 or "",
            frames_base64=req.frames_base64 or [],
        )

        return result

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e),
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Media analysis failed: {type(e).__name__}: {e}",
        )


@app.post("/media/analyze-turn")
def analyze_media_turn(
    req: AnalyzeMediaTurnRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """
    Analyze uploaded image/video media and process it as a normal FAUST turn.

    Workflow rule:
    - Frontend saves encrypted media to Drive first.
    - Frontend sends canonical Drive metadata here:
      drive_media_file_id, drive_media_file_name, drive_media_folder_id.
    - MediaAnalyzer summarizes/extracts visible media content.
    - This route builds a normalized media message with Drive metadata.
    - run_demo_turn sends that message to the orchestrator.
    - The orchestrator decides whether Artifact Trigger, Extractor, Verifier,
      and SMD are allowed.

    In the current FAUST role model:
    - "User" means Recipient / possible victim / FAUST user.
    - "Other Person" means Sender / person or account being evaluated.

    Therefore, User media is conversation context/evidence only. It should not
    trigger sender-side SMD. That rule belongs in the orchestrator.
    """

    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        account = _require_active_demo_account(username)

        speaker = (req.speaker or "").strip()
        if speaker not in {"User", "Other Person"}:
            raise HTTPException(
                status_code=400,
                detail='speaker must be either "User" or "Other Person".',
            )

        media_kind = (req.media_kind or "image").strip().lower()
        if media_kind not in {"image", "video"}:
            raise HTTPException(
                status_code=400,
                detail='media_kind must be either "image" or "video".',
            )

        decrypted_state = decrypt_state(req.encrypted_state_token)

        if req.turn is not None:
            turn = int(req.turn)
        else:
            existing_messages = (
                decrypted_state.get("messages", []) if decrypted_state else []
            )

            max_turn = 0
            for msg in existing_messages:
                try:
                    max_turn = max(max_turn, int(msg.get("turn", 0)))
                except Exception:
                    continue

            turn = max_turn + 1

        analyzer = MediaAnalyzer()

        media_result = analyzer.analyze_media_base64(
            caption=req.caption,
            speaker=speaker,
            media_kind=media_kind,
            filename=req.filename,
            image_base64=req.image_base64 or "",
            frames_base64=req.frames_base64 or [],
        )

        media_content = media_result.get("media_content", "") or ""
        extraction_result = media_result.get("extraction_result", {}) or {}
        turn_text = media_result.get("turn_text", "") or ""

        if not turn_text.strip():
            caption = (req.caption or "").strip()
            pieces = []

            if caption:
                pieces.append(f"Caption: {caption}")

            if media_content:
                pieces.append(f"Media content: {media_content}")

            if extraction_result:
                pieces.append(f"Visible/extracted media details: {extraction_result}")

            turn_text = "\n".join(pieces).strip() or "[Media sent]"

        internal_message = {
            "turn": turn,
            "speaker": speaker,
            "text": turn_text,
            "message_type": "media",
            "media_kind": media_result.get("media_kind", media_kind),
            "media_analysis": {
                "caption": req.caption or "",
                "filename": req.filename or "uploaded_media",
                "media_content": media_content,
                "extraction_result": extraction_result,
                "frames_analyzed": media_result.get("frames_analyzed", 1),
                "video_analysis_note": media_result.get("video_analysis_note", ""),
            },
        }

        if req.message_id:
            internal_message["id"] = req.message_id

        if req.drive_media_file_id:
            internal_message["drive_media_file_id"] = req.drive_media_file_id

        if req.drive_media_file_name:
            internal_message["drive_media_file_name"] = req.drive_media_file_name

        if req.drive_media_folder_id:
            internal_message["drive_media_folder_id"] = req.drive_media_folder_id

        internal_message["original_filename"] = (
            req.original_filename or req.filename or "uploaded_media"
        )

        if req.media_mime_type:
            internal_message["media_mime_type"] = req.media_mime_type

        server_usage = build_usage_from_account(account)

        result = run_demo_turn(
            message=internal_message,
            state=decrypted_state,
            usage=server_usage,
            language=req.language,
            output_dir="frontend_output",
        )

        updated_account = update_usage_from_result(username, result["usage"])
        safe_usage = build_usage_from_account(updated_account)

        encrypted_state_token = encrypt_state(result["state"])

        investigator_summary = (
            result.get("state", {}).get("investigator_state", {}).get("summary", {})
            or {}
        )

        scam_status = investigator_summary.get("scam_status", "unclear")

        display_message = {
            "turn": turn,
            "speaker": speaker,
            "text": turn_text,
            "message_type": "media",
            "media_kind": media_result.get("media_kind", media_kind),
        }

        if req.message_id:
            display_message["id"] = req.message_id

        if req.drive_media_file_id:
            display_message["drive_media_file_id"] = req.drive_media_file_id

        if req.drive_media_file_name:
            display_message["drive_media_file_name"] = req.drive_media_file_name

        if req.drive_media_folder_id:
            display_message["drive_media_folder_id"] = req.drive_media_folder_id

        display_message["original_filename"] = (
            req.original_filename or req.filename or "uploaded_media"
        )

        if req.media_mime_type:
            display_message["media_mime_type"] = req.media_mime_type

        safe_response = {
            "ok": result.get("ok", True),
            "display_message": display_message,
            "encrypted_state_token": encrypted_state_token,
            "usage": safe_usage,
            "progress": result.get("progress"),
            "alert": result.get("alert"),
            "scam_status": scam_status,
            "media_summary": {
                "media_kind": media_result.get("media_kind", media_kind),
                "frames_analyzed": media_result.get("frames_analyzed", 1),
                "video_analysis_note": media_result.get("video_analysis_note", ""),
            },
        }

        if "error" in result:
            safe_response["error"] = result["error"]

        return safe_response

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e),
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Media turn analysis failed: {type(e).__name__}: {e}",
        )


# ---------------------------------------------------------------------
# Report endpoints
# ---------------------------------------------------------------------


@app.post("/report/draft")
def generate_report_draft(
    req: GenerateReportRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)
        _require_active_demo_account(req.demo_user_id or "")

        decrypted_state = decrypt_state(req.encrypted_state_token)

        report = generate_report_from_state(
            decrypted_state,
            user_location=req.user_location,
            incident_status=req.incident_status,
            additional_details=req.additional_details,
        )

        return {
            "ok": True,
            "report": report,
        }

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e),
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Report generation failed: {type(e).__name__}: {e}",
        )


@app.post("/report/package")
def generate_report_package(
    req: GenerateReportRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)
        _require_active_demo_account(req.demo_user_id or "")

        decrypted_state = decrypt_state(req.encrypted_state_token)

        report, zip_bytes, zip_filename = generate_report_package_from_state(
            decrypted_state,
            user_location=req.user_location,
            incident_status=req.incident_status,
            additional_details=req.additional_details,
            demo_user_id=req.demo_user_id,
            edited_report=req.edited_report,
        )

        return StreamingResponse(
            io.BytesIO(zip_bytes),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_filename}"'},
        )

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e),
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Report package generation failed: {type(e).__name__}: {e}",
        )


# ---------------------------------------------------------------------
# Authentication endpoint
# ---------------------------------------------------------------------


@app.post("/auth/email-status")
def backend_email_status(
    req: EmailStatusRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """
    Determine whether a verified ConvoSatya account already uses this email.

    This endpoint returns only an existence flag. It does not expose the
    username, account details, password status, or authentication provider.
    """

    _require_frontend_secret(x_faust_frontend_secret)

    try:
        normalized_email = normalize_email(req.email)
    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e),
        )

    return {
        "ok": True,
        "exists": email_exists(normalized_email),
    }


@app.post("/auth/password-reset/start")
def password_reset_start(
    req: PasswordResetStartRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """
    Start a password reset without exposing whether the email exists.
    """

    _require_frontend_secret(x_faust_frontend_secret)

    try:
        reset_request = create_password_reset_request(req.email)
    except ValueError:
        # Malformed addresses may be rejected, but account existence must not
        # change the public response.
        reset_request = None

    if reset_request:
        try:
            send_password_reset_email(
                reset_request["email"],
                reset_request["code"],
            )
        except Exception:
            # Do not return a different response for existing accounts because
            # that would leak account existence.
            auth_logger.exception(
                "Password reset email delivery failed for email=%s",
                reset_request["email"],
            )

    return {
        "ok": True,
        "message": (
            "If an account exists for this email, " "we sent a password reset code."
        ),
    }


@app.post("/auth/password-reset/complete")
def password_reset_complete(
    req: PasswordResetCompleteRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)

    try:
        complete_password_reset(
            req.email,
            req.code,
            req.new_password,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    return {
        "ok": True,
        "message": "Your password has been reset.",
    }


@app.post("/auth/login")
def backend_login(
    req: BackendLoginRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)

    account = authenticate_demo_account(req.username, req.password)

    if not account:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials.",
        )

    return {
        "ok": True,
        "account": account,
    }


@app.post("/auth/register/start")
def backend_register_start(
    req: RegisterStartRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """Stage a sign-up and email a verification code. No account is created
    until the code is confirmed at /auth/register/verify."""
    _require_frontend_secret(x_faust_frontend_secret)

    try:
        pending = create_pending_registration(
            username=req.username,
            password=req.password,
            email=req.email,
            display_name=req.display_name,
            first_name=req.first_name,
            last_name=req.last_name,
            date_of_birth=req.date_of_birth,
            accepted_terms=req.accepted_terms,
            wishlist_faust=req.wishlist_faust,
        )
    except ValueError as e:
        message = str(e)
        status = 409 if ("already taken" in message or "already exists" in message) else 400
        raise HTTPException(status_code=status, detail=message)

    try:
        send_verification_email(pending["email"], pending["code"])
    except Exception as e:
        raise HTTPException(
            status_code=502,
            detail=f"Could not send the verification email: {e}",
        )

    return {
        "ok": True,
        "pending_id": pending["pending_id"],
        "email": pending["email"],
    }


@app.post("/auth/register/verify")
def backend_register_verify(
    req: RegisterVerifyRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """Confirm the emailed code and create the account."""
    _require_frontend_secret(x_faust_frontend_secret)

    try:
        account = verify_pending_registration(req.pending_id, req.code)
    except ValueError as e:
        message = str(e)
        status = 409 if ("already taken" in message or "already exists" in message) else 400
        raise HTTPException(status_code=status, detail=message)

    return {
        "ok": True,
        "account": account,
    }


@app.post("/auth/register/resend")
def backend_register_resend(
    req: RegisterResendRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """Issue and email a fresh verification code."""
    _require_frontend_secret(x_faust_frontend_secret)

    try:
        result = resend_pending_code(req.pending_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    try:
        send_verification_email(result["email"], result["code"])
    except Exception as e:
        raise HTTPException(
            status_code=502,
            detail=f"Could not send the verification email: {e}",
        )

    return {"ok": True, "email": result["email"]}


@app.post("/auth/google/start")
def google_auth_start(
    req: GoogleAuthStartRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)
    cfg = _google_auth_oauth_config()
    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": cfg["redirect_uri"],
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "online",
        "prompt": "select_account",
        "state": req.state,
    }
    authorization_url = (
        "https://accounts.google.com/o/oauth2/v2/auth?"
        + urllib.parse.urlencode(params)
    )
    return {"ok": True, "authorization_url": authorization_url}


@app.post("/auth/google/exchange")
def google_auth_exchange(
    req: GoogleAuthExchangeRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)
    cfg = _google_auth_oauth_config()

    token_response = requests.post(
        "https://oauth2.googleapis.com/token",
        data={
            "code": req.code,
            "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "redirect_uri": cfg["redirect_uri"],
            "grant_type": "authorization_code",
        },
        timeout=30,
    )
    if not token_response.ok:
        raise HTTPException(status_code=400, detail="Google token exchange failed.")
    access_token = token_response.json().get("access_token")
    if not access_token:
        raise HTTPException(status_code=400, detail="Google did not return an access token.")

    userinfo_response = requests.get(
        "https://www.googleapis.com/oauth2/v2/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=20,
    )
    if not userinfo_response.ok:
        raise HTTPException(status_code=400, detail="Could not fetch Google profile.")
    info = userinfo_response.json()
    
    if info.get("verified_email") is not True:
        raise HTTPException(
            status_code=400,
            detail="Google email address is not verified.",
        )
    
    google_id = info.get("id")
    if not google_id:
        raise HTTPException(status_code=400, detail="Google profile is missing an id.")

    email = info.get("email")
    existing_username = resolve_or_link_google(google_id, email)
    if existing_username:
        account = get_demo_account(existing_username)
        _maybe_capture_google_avatar(existing_username, info.get("picture"), account)
        return {
            "ok": True,
            "status": "existing",
            "username": existing_username,
            "account": get_demo_account(existing_username),
        }

    # Brand-new Google user: do NOT create yet. Hand back a short-lived signed
    # token carrying the verified identity; the user picks a username next.
    payload = {
        "sub": google_id,
        "email": email,
        "first": info.get("given_name"),
        "last": info.get("family_name"),
        "picture": info.get("picture"),
        "exp": time.time() + 900,
    }
    return {
        "ok": True,
        "status": "needs_username",
        "pending_token": _sign_pending_google(payload),
        "suggested_username": suggest_username(email),
    }


@app.post("/auth/google/id-token")
def google_auth_id_token(
    req: GoogleIdTokenRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """Google Identity Services (One Tap / FedCM button) sign-in. Verifies the
    ID token in place of the redirect authorization-code exchange, then branches
    identically: returning user -> signed in; new user -> pick a username."""
    _require_frontend_secret(x_faust_frontend_secret)
    claims = _verify_google_id_token(req.credential)
    
    if claims.get("email_verified") is not True:
        raise HTTPException(
            status_code=400,
            detail="Google email address is not verified.",
        )

    google_id = claims.get("sub")
    email = claims.get("email")
    picture = claims.get("picture")

    existing_username = resolve_or_link_google(google_id, email)
    if existing_username:
        account = get_demo_account(existing_username)
        _maybe_capture_google_avatar(existing_username, picture, account)
        return {
            "ok": True,
            "status": "existing",
            "username": existing_username,
            "account": get_demo_account(existing_username),
        }

    # Brand-new Google user: hand back a short-lived signed token carrying the
    # verified identity; the user picks a username next (same as the redirect
    # flow's needs_username branch).
    payload = {
        "sub": google_id,
        "email": email,
        "first": claims.get("given_name"),
        "last": claims.get("family_name"),
        "picture": picture,
        "exp": time.time() + 900,
    }
    return {
        "ok": True,
        "status": "needs_username",
        "pending_token": _sign_pending_google(payload),
        "suggested_username": suggest_username(email),
    }


@app.post("/auth/google/complete")
def google_auth_complete(
    req: GoogleAuthCompleteRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)
    data = _verify_pending_google(req.pending_token)

    # Idempotency: if this Google identity already got an account (e.g. double
    # submit), just return it instead of erroring.
    already = resolve_or_link_google(data.get("sub", ""), data.get("email"))
    if already:
        account = get_demo_account(already)
        _maybe_capture_google_avatar(already, data.get("picture"), account)
        return {"ok": True, "account": get_demo_account(already), "username": already}

    try:
        account = create_google_account(
            username=req.username,
            google_sub=data["sub"],
            email=data.get("email"),
            first_name=data.get("first"),
            last_name=data.get("last"),
            date_of_birth=req.date_of_birth,
            accepted_terms=req.accepted_terms,
            wishlist_faust=req.wishlist_faust,
        )
    except ValueError as e:
        message = str(e)
        status = 409 if "taken" in message else 400
        raise HTTPException(status_code=status, detail=message)

    _maybe_capture_google_avatar(
        account.get("username", ""), data.get("picture"), account
    )
    account = get_demo_account(account.get("username", "")) or account
    return {"ok": True, "account": account, "username": account.get("username")}


@app.post("/account/update")
def account_update(
    req: AccountUpdateRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)
    try:
        account = update_account_profile(
            current_username=req.current_username,
            first_name=req.first_name,
            last_name=req.last_name,
            new_username=req.new_username,
        )
    except ValueError as e:
        message = str(e)
        status = 409 if "taken" in message else 400
        raise HTTPException(status_code=status, detail=message)
    return {"ok": True, "account": account, "username": account.get("username")}


@app.post("/account/password")
def account_password_change(
    req: AccountPasswordChangeRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    """
    Change an authenticated user's password after verifying their current one.
    """

    _require_frontend_secret(x_faust_frontend_secret)

    username = (req.current_username or "").strip().lower()

    # Confirm the supplied account exists and is active.
    _require_active_demo_account(username)

    try:
        change_account_password(
            username=username,
            current_password=req.current_password,
            new_password=req.new_password,
        )

    except PermissionError as exc:
        raise HTTPException(
            status_code=401,
            detail=str(exc),
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    return {
        "ok": True,
        "message": "Your password has been changed.",
    }


# ---------------------------------------------------------------------
# Admin account endpoints
# ---------------------------------------------------------------------


@app.get("/admin/accounts")
def admin_list_accounts(
    query: str = Query(
        default="",
        max_length=100,
    ),
    account_filter: str = Query(
        default="all",
        alias="filter",
    ),
    limit: int = Query(
        default=25,
        ge=1,
        le=100,
    ),
    cursor: Optional[str] = Query(
        default=None,
    ),
    x_faust_admin_key: Optional[str] = Header(default=None),
):
    _require_admin_key(x_faust_admin_key)

    try:
        page = list_demo_accounts_page(
            query=query,
            account_filter=account_filter,
            limit=limit,
            cursor=cursor,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    return {
        "ok": True,
        **page,
    }


@app.get("/admin/accounts/stats")
def admin_account_stats(
    x_faust_admin_key: Optional[str] = Header(default=None),
):
    _require_admin_key(x_faust_admin_key)

    return {
        "ok": True,
        "stats": get_admin_account_stats(),
    }


@app.patch("/admin/accounts/{username}")
def admin_update_account(
    username: str,
    req: UpdateAccountRequest,
    x_faust_admin_key: Optional[str] = Header(default=None),
):
    _require_admin_key(x_faust_admin_key)

    account = update_account_limits(
        username,
        active=req.active,
        faust_access=req.faust_access,
        messages_limit=req.messages_limit,
        verifier_credits_limit=req.verifier_credits_limit,
        url_checks_limit=req.url_checks_limit,
        contact_checks_limit=req.contact_checks_limit,
        notes=req.notes,
    )

    if not account:
        raise HTTPException(status_code=404, detail="Account not found.")

    return {
        "ok": True,
        "account": account,
    }


@app.post("/admin/accounts/{username}/reset")
def admin_reset_account_usage(
    username: str,
    x_faust_admin_key: Optional[str] = Header(default=None),
):
    _require_admin_key(x_faust_admin_key)

    account = reset_account_usage(username)

    if not account:
        raise HTTPException(status_code=404, detail="Account not found.")

    return {
        "ok": True,
        "account": account,
    }


@app.post("/account/avatar")
async def account_avatar_upload(
    demo_user_id: str = Form(...),
    file: UploadFile = File(...),
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)
    username = (demo_user_id or "").strip()
    _require_active_demo_account(username)

    user_id = get_user_id(username)
    if not user_id:
        raise HTTPException(status_code=404, detail="Account not found.")

    raw = await file.read()
    try:
        avatar_url = upload_avatar(user_id, raw)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Could not store the image: {e}")

    set_avatar(username, avatar_url=avatar_url, avatar_source="uploaded")
    return {"ok": True, "avatar_url": avatar_url, "avatar_source": "uploaded"}


@app.post("/account/avatar/delete")
def account_avatar_delete(
    req: AvatarDeleteRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_frontend_secret(x_faust_frontend_secret)
    username = (req.demo_user_id or "").strip()
    _require_active_demo_account(username)

    user_id = get_user_id(username)
    if user_id:
        delete_avatar(user_id)
    clear_avatar(username)
    return {"ok": True, "avatar_url": None, "avatar_source": "none"}


@app.delete("/admin/accounts/{username}")
def admin_delete_account(
    username: str,
    x_faust_admin_key: Optional[str] = Header(default=None),
):
    _require_admin_key(x_faust_admin_key)

    user_id = get_user_id(username)
    deleted = delete_demo_account(username)

    if not deleted:
        raise HTTPException(status_code=404, detail="Account not found.")

    if user_id:
        delete_avatar(user_id)

    return {
        "ok": True,
        "deleted_username": username,
    }


# ---------------------------------------------------------------------
# Google Drive connection endpoints
# ---------------------------------------------------------------------


@app.post("/drive/status")
def drive_status(
    req: DriveStatusRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        return {
            "ok": True,
            "drive": get_drive_status(username),
        }

    except HTTPException:
        raise

    except Exception as e:
        logger.exception(
            "Drive media restore failed for username=%s drive_file_id=%s",
            username,
            req.drive_file_id,
        )

        raise HTTPException(
            status_code=500,
            detail=f"Drive media restore failed: {type(e).__name__}: {e}",
        )


@app.post("/drive/disconnect")
def drive_disconnect(
    req: DriveDisconnectRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        return {
            "ok": True,
            "drive": mark_drive_disconnected(username),
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive disconnect failed: {type(e).__name__}: {e}",
        )


@app.post("/drive/oauth/start")
def drive_oauth_start(
    req: DriveOAuthStartRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        cfg = _google_drive_oauth_config()
        state = create_drive_oauth_state(username)

        params = {
            "client_id": cfg["client_id"],
            "redirect_uri": cfg["redirect_uri"],
            "response_type": "code",
            "scope": "openid email https://www.googleapis.com/auth/drive.file",
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "true",
            "state": state,
        }

        authorization_url = (
            "https://accounts.google.com/o/oauth2/v2/auth?"
            + urllib.parse.urlencode(params)
        )

        return {
            "ok": True,
            "authorization_url": authorization_url,
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive OAuth start failed: {type(e).__name__}: {e}",
        )


@app.post("/drive/oauth/callback")
def drive_oauth_callback(
    req: DriveOAuthCallbackRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = get_username_by_drive_oauth_state(req.state)
        if not username:
            raise HTTPException(status_code=400, detail="Invalid OAuth state.")

        _require_active_demo_account(username)

        cfg = _google_drive_oauth_config()

        token_response = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": req.code,
                "client_id": cfg["client_id"],
                "client_secret": cfg["client_secret"],
                "redirect_uri": cfg["redirect_uri"],
                "grant_type": "authorization_code",
            },
            timeout=30,
        )
        token_response.raise_for_status()

        token_data = token_response.json()

        access_token = token_data.get("access_token")
        refresh_token = token_data.get("refresh_token")
        expires_in = token_data.get("expires_in")
        scope = token_data.get("scope")

        if not access_token:
            raise HTTPException(
                status_code=400,
                detail="Google did not return an access token.",
            )

        # One "ConvoSatya" folder per connect, with separate Faust + OSM
        # subfolders so each product's data is cleanly isolated.
        parent = _create_drive_folder(access_token, folder_name="ConvoSatya")
        faust_folder = _create_drive_folder(
            access_token, folder_name="Faust", parent_id=parent["folder_id"]
        )
        osm_folder = _create_drive_folder(
            access_token, folder_name="OSM", parent_id=parent["folder_id"]
        )
        google_email = _get_google_user_email(access_token)

        drive = mark_drive_connected_oauth(
            username,
            folder_id=faust_folder["folder_id"],
            folder_name=parent["folder_name"],
            osm_folder_id=osm_folder["folder_id"],
            google_account_email=google_email,
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=expires_in,
            scope=scope,
        )

        return {
            "ok": True,
            "drive": drive,
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive OAuth callback failed: {type(e).__name__}: {e}",
        )


# ---------------------------------------------------------------------
# Google Drive encrypted backup endpoints
# ---------------------------------------------------------------------


@app.post("/drive/backup/save")
def drive_backup_save(
    req: DriveBackupSaveRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        result = save_conversation_snapshot_to_drive(
            username,
            snapshot=req.snapshot,
        )

        return {
            "ok": True,
            "backup": result,
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive backup save failed: {type(e).__name__}: {e}",
        )


@app.post("/drive/backup/restore")
def drive_backup_restore(
    req: DriveBackupRestoreRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        result = restore_conversation_snapshot_from_drive(username)

        return {
            "ok": True,
            "backup": result,
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive backup restore failed: {type(e).__name__}: {e}",
        )


@app.post("/drive/media/save")
def drive_media_save(
    req: DriveMediaSaveRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        if req.speaker not in {"User", "Other Person"}:
            raise HTTPException(
                status_code=400,
                detail='speaker must be either "User" or "Other Person".',
            )

        result = save_encrypted_media_to_drive(
            username,
            message_id=req.message_id,
            turn=req.turn,
            speaker=req.speaker,
            media_kind=req.media_kind,
            original_filename=req.original_filename,
            mime_type=req.mime_type,
            caption=req.caption,
            media_base64=req.media_base64,
        )

        return {
            "ok": True,
            "media": result,
        }

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive media save failed: {type(e).__name__}: {e}",
        )


@app.post("/drive/media/restore")
def drive_media_restore(
    req: DriveMediaRestoreRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        result = restore_encrypted_media_from_drive(
            username,
            drive_file_id=req.drive_file_id,
        )

        return {
            "ok": True,
            "media": result,
        }

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive media restore failed: {type(e).__name__}: {e}",
        )

@app.post("/drive/media/delete")
def drive_media_delete(
    req: DriveMediaDeleteRequest,
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    try:
        _require_frontend_secret(x_faust_frontend_secret)

        username = (req.demo_user_id or "").strip()
        _require_active_demo_account(username)

        result = delete_encrypted_media_from_drive(
            username=username,
            drive_file_ids=req.drive_file_ids,
        )

        failed = result.get("failed_file_ids", [])

        if failed:
            raise HTTPException(
                status_code=500,
                detail={
                    "message": "Some encrypted media files could not be deleted.",
                    "delete_result": result,
                },
            )

        return {
            "ok": True,
            "delete_result": result,
        }

    except HTTPException:
        raise

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Drive media delete failed: {type(e).__name__}: {e}",
        )


# End of api_app.py
