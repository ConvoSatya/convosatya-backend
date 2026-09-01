from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Literal, Optional
from uuid import uuid4
import os
import random
import sqlite3

import hashlib
import json
import math
import re
import urllib.parse

import fitz
import asyncio
import httpx
from fastapi import APIRouter, UploadFile, File, HTTPException, Header, Depends, Response
from pydantic import BaseModel

import contextvars
import tempfile
from collections import OrderedDict

import avatar_service
import osm_drive
import osm_prompts

FAUST_FRONTEND_SHARED_SECRET = os.getenv("FAUST_FRONTEND_SHARED_SECRET", "").strip()


def _require_osm_secret(secret: Optional[str]) -> None:
    expected = FAUST_FRONTEND_SHARED_SECRET
    if not expected:
        raise HTTPException(
            status_code=500, detail="Missing FAUST_FRONTEND_SHARED_SECRET on backend."
        )
    if not secret or secret != expected:
        raise HTTPException(status_code=403, detail="Invalid frontend shared secret.")


_osm_request_ctx: contextvars.ContextVar[dict] = contextvars.ContextVar(
    "osm_request_ctx", default={}
)

OSM_TMP_DIR = Path(tempfile.gettempdir()) / "osm_dbs"
OSM_TMP_DIR.mkdir(parents=True, exist_ok=True)


def current_osm_user() -> str:
    username = _osm_request_ctx.get().get("username")
    if not username:
        raise HTTPException(status_code=401, detail="OSM user context missing.")
    return username


def _local_db_path(username: str) -> Path:
    safe = "".join(c for c in username if c.isalnum() or c in ("_", "-")) or "user"
    return OSM_TMP_DIR / f"osm_{safe}.db"


def _sync_user_username(username: str, db_path: Path) -> None:
    """Keep OSM's display handle (user_username) equal to the global username.
    Only writes when it differs, to avoid needless changes."""
    token = _osm_request_ctx.set({"username": username, "db_path": str(db_path)})
    try:
        with get_db_connection() as _conn:
            row = _conn.execute(
                "SELECT value FROM settings WHERE key = 'user_username'"
            ).fetchone()
            current = row["value"] if row else None
            if current != username:
                _conn.execute(
                    "UPDATE settings SET value = ? WHERE key = 'user_username'",
                    (username,),
                )
                _conn.commit()
    finally:
        _osm_request_ctx.reset(token)


def _ensure_local_db(username: str, db_path: Path) -> None:
    data = osm_drive.download_osm_db(username)
    if data is not None:
        db_path.write_bytes(data)
        # Bring an older Drive db up to date (idempotent schema + version-gated
        # default-agent sync) before the request reads it. Already under the
        # per-user lock; changes are pushed back by the request lifecycle.
        _migrate_db(username, db_path)
        _sync_user_username(username, db_path)
        # Confirm on record so a later "not found" can't masquerade as a new user.
        osm_drive.mark_osm_db_created(username)
        return

    # download returned None: the OSM database file wasn't found in the folder.
    # Safety guard: if this user has *ever* had an OSM database, "not found" almost
    # certainly means a transient Drive/auth issue (wrong folder, indexing lag),
    # NOT a brand-new user. Refuse to create+upload a fresh DB, which would
    # overwrite their real data. Fail loudly instead so the request just errors.
    if osm_drive.has_osm_db_record(username):
        raise RuntimeError(
            "Your OSM database wasn't found in Drive even though it should exist. "
            "This is usually a temporary Google Drive/connection issue — please try "
            "again in a moment. (OSM did not change or reset your data.)"
        )

    # Genuinely new user: create a fresh database and record that it now exists.
    if db_path.exists():
        db_path.unlink()
    token = _osm_request_ctx.set({"username": username, "db_path": str(db_path)})
    try:
        sqlite3.connect(db_path).close()
        apply_migrations()
    finally:
        _osm_request_ctx.reset(token)
    _sync_user_username(username, db_path)
    osm_drive.upload_osm_db(username, db_path.read_bytes())
    osm_drive.mark_osm_db_created(username)


def _push_local_db(username: str, db_path: Path) -> None:
    if db_path.exists():
        osm_drive.upload_osm_db(username, db_path.read_bytes())


async def osm_request_lifecycle(
    x_osm_user: Optional[str] = Header(default=None),
    x_faust_frontend_secret: Optional[str] = Header(default=None),
):
    _require_osm_secret(x_faust_frontend_secret)
    username = (x_osm_user or "").strip()
    if not username:
        raise HTTPException(status_code=401, detail="Missing x-osm-user header.")
    lock = osm_drive.get_user_lock(username)
    db_path = _local_db_path(username)
    async with lock:
        await asyncio.to_thread(_ensure_local_db, username, db_path)
        token = _osm_request_ctx.set({"username": username, "db_path": str(db_path)})
        try:
            yield
            await asyncio.to_thread(_push_local_db, username, db_path)
        finally:
            _osm_request_ctx.reset(token)


router = APIRouter(dependencies=[Depends(osm_request_lifecycle)])


async def osm_media_auth(
    x_osm_user: Optional[str] = Header(default=None),
    x_faust_frontend_secret: Optional[str] = Header(default=None),
) -> str:
    """Minimal auth for binary media routes: validate the shared secret and return
    the caller's username. Unlike osm_request_lifecycle it does NOT pull/push the
    OSM db — agent pictures are frequent <img> requests and only need the caller's
    Drive token plus the file id carried in the URL."""
    _require_osm_secret(x_faust_frontend_secret)
    username = (x_osm_user or "").strip()
    if not username:
        raise HTTPException(status_code=401, detail="Missing x-osm-user header.")
    return username


# Mounted alongside `router` under /osm, but without the db lifecycle dependency.
media_router = APIRouter()

# Generation timeouts.
# Local models (Ollama) can be very slow on large/"thinking" models running on
# consumer hardware, so we give them a generous read timeout. Remote API
# providers are fast and reliable, so they keep a tighter bound.
LOCAL_GENERATION_TIMEOUT = httpx.Timeout(1800.0, connect=15.0)
REMOTE_GENERATION_TIMEOUT = httpx.Timeout(300.0, connect=15.0)

# Max times a failed comment-queue job is retried before being marked failed.
MAX_COMMENT_JOB_ATTEMPTS = 3

# Per-user resource caps (each user has their own OSM database). Enforced
# server-side; the frontend mirrors them for UX.
MAX_USER_CREATED_AGENTS = 20   # excludes the seeded starter agents (is_default=1)
MAX_POSTS = 25                 # saved + unsaved combined
MAX_COMMENTS_PER_POST = 30     # blocks new USER comments past this; agent-queue
# overshoot is tolerated
AGENT_REPLY_CHAIN_LIMIT = 4    # max agent->agent "must reply back" hops per post,
# so a two-agent volley can't monopolize the thread and lock the composer
MAX_DOCUMENTS = 10             # uploaded source PDFs
MIN_ENABLED_AGENTS = 3         # the feed needs a minimum of enabled voices; users
# can't disable/delete below this floor
MAX_AGENT_NAME_CHARS = 50
MAX_AGENT_USERNAME_CHARS = 20
MAX_AGENT_PERSONALITY_CHARS = 500
MAX_ROLE_TAGS = 5              # role/tag is a comma-separated list of tokens
MAX_ROLE_TAG_CHARS = 20       # per individual tag


def normalize_role_tags(raw: str) -> str:
    """Parse the comma-separated role/tag field into a clean, validated list and
    return it re-joined as 'tag1, tag2'. Each tag is a single token: spaces are
    converted to hyphens, only letters/numbers/hyphens are allowed, and both the
    tag count and per-tag length are capped. Raises HTTPException on any problem."""
    tokens: list[str] = []
    for piece in raw.split(","):
        # Spaces inside a tag become hyphens ("very friendly" -> "very-friendly").
        token = re.sub(r"\s+", "-", piece.strip())
        token = re.sub(r"-{2,}", "-", token).strip("-")
        if not token:
            continue

        if not re.fullmatch(r"[A-Za-z0-9-]+", token):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Role/tags can only contain letters, numbers, and hyphens "
                    "(no spaces — use hyphens instead)."
                ),
            )

        if len(token) > MAX_ROLE_TAG_CHARS:
            raise HTTPException(
                status_code=400,
                detail=f"Each role/tag must be {MAX_ROLE_TAG_CHARS} characters or fewer.",
            )

        # Skip case-insensitive duplicates while preserving order.
        if not any(existing.lower() == token.lower() for existing in tokens):
            tokens.append(token)

    if not tokens:
        raise HTTPException(status_code=400, detail="At least one role/tag is required.")

    if len(tokens) > MAX_ROLE_TAGS:
        raise HTTPException(
            status_code=400,
            detail=f"You can add at most {MAX_ROLE_TAGS} role/tags.",
        )

    return ", ".join(tokens)


def count_enabled_agents() -> int:
    with get_db_connection() as connection:
        return connection.execute(
            "SELECT COUNT(*) AS c FROM agents WHERE enabled = 1"
        ).fetchone()["c"]


def count_documents() -> int:
    with get_db_connection() as connection:
        return connection.execute(
            "SELECT COUNT(*) AS c FROM documents"
        ).fetchone()["c"]


def count_posts_for_document(document_id: str) -> int:
    with get_db_connection() as connection:
        return connection.execute(
            "SELECT COUNT(*) AS c FROM posts WHERE source_document_id = ?",
            (document_id,),
        ).fetchone()["c"]


def count_posts() -> int:
    with get_db_connection() as connection:
        return connection.execute("SELECT COUNT(*) AS c FROM posts").fetchone()["c"]


def count_user_created_agents() -> int:
    with get_db_connection() as connection:
        return connection.execute(
            "SELECT COUNT(*) AS c FROM agents WHERE is_default = 0"
        ).fetchone()["c"]


def count_post_comments(post_id: str) -> int:
    with get_db_connection() as connection:
        return connection.execute(
            "SELECT COUNT(*) AS c FROM comments WHERE post_id = ?",
            (post_id,),
        ).fetchone()["c"]

# Failures caused by connectivity/infrastructure (the bridge is closed, Ollama
# is down, the provider is unreachable, an API key is bad, etc.) are NOT the
# fault of the specific comment, so they must not consume its limited retry
# budget — otherwise a temporary outage permanently drops the comment. These
# mirror the frontend's connection-health reasons. A job that fails for one of
# these is requeued (and refunded its attempt) instead of counting toward the
# strike limit. "bad_request" / empty output are genuine per-job errors and DO
# count.
CONNECTION_ISSUE_REASONS = {
    "bridge_unreachable",
    "token_invalid",
    "ollama_unreachable",
    "model_unavailable",
    "api_auth",
    "connect_error",
    "provider_error",
    "read_timeout",
    "rate_limited",
}

# Sentinel stored in comment_queue.error to mark a job that is parked waiting for
# the connection to come back (surfaced in the queue status as "waiting").
WAITING_RECONNECT_MARKER = "waiting_reconnect"


def reason_is_connection_issue(reason: Optional[str]) -> bool:
    return (reason or "").strip() in CONNECTION_ISSUE_REASONS

# Smallest context window we will ever request, and extra room reserved for the
# model's own response on top of the prompt when sizing num_ctx.
MIN_LOCAL_CONTEXT = 2048
LOCAL_OUTPUT_HEADROOM_TOKENS = 1024

# Cache of model_name -> trained context length (from Ollama /api/show), so we
# do not hit the show endpoint on every generation. None means "asked, unknown".
ollama_context_limit_cache: dict[str, int | None] = {}

agent_generation_counter_lock = asyncio.Lock()
active_agent_generation_count = 0

# OSM data is stored per-user in Google Drive (see osm_drive.py); no local dirs.


# -------------------------
# Types / Models
# -------------------------

AuthorType = Literal["user", "agent"]
GenerationMode = Literal["local", "api"]
ProviderType = Literal[
    "ollama",
    "ollama_cloud",
    "openai",
    "anthropic",
    "google",
    "deepseek",
]

LOCAL_ONLY_PROVIDERS = {"ollama"}
API_ONLY_PROVIDERS = {
    "ollama_cloud",
    "openai",
    "anthropic",
    "google",
    "deepseek",
}

AgentGender = Literal["male", "female", "neutral", "other"]
# An agent's stance toward claims it encounters. "skeptical" agents challenge and
# correct weak/unsupported claims (the anti-"yes man" persona) instead of
# agreeing reflexively; "agreeable" leans supportive; "neutral" is balanced.
AgentDisposition = Literal["agreeable", "neutral", "skeptical"]

AgentCategory = Literal[
    "companionship_reflection",
    "fun_imagination",
    "life_interests",
    "study_research",
    "work_productivity",
]

AgentStorageCategory = Literal[
    "companionship_reflection",
    "fun_imagination",
    "life_interests",
    "study_research",
    "work_productivity",
    "custom",
]

class CreatePostRequest(BaseModel):
    author_type: AuthorType
    author_name: str
    author_username: Optional[str] = None
    body: str
    document_id: Optional[str] = None


class Post(CreatePostRequest):
    id: str
    agent_id: Optional[str] = None
    source_document_id: Optional[str] = None
    source_context_pages: Optional[str] = None
    is_saved: bool = False
    expires_at: str
    created_at: str


class UpdatePostSavedRequest(BaseModel):
    is_saved: bool


class AppSettings(BaseModel):
    generation_mode: GenerationMode = "local"
    provider: ProviderType = "ollama"
    model_name: str = "qwen3:8b"
    user_username: str = "you"
    agent_category: AgentCategory = "companionship_reflection"
    post_expiry_minutes: int = 120
    enable_agent_emotion: bool = False
    enable_document_grounding: bool = True
    max_parallel_agent_generations: int = 1
    # Upper bound (in tokens) for the Ollama context window (num_ctx) we will
    # request for local models. Larger windows allocate more memory and run
    # slower, so this caps how big we ever go regardless of what the model
    # supports. The effective num_ctx is min(prompt-need, model-max, this).
    max_local_context: int = 8192
    bridge_base_url: str = "http://127.0.0.1:17645"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_api_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    google_api_key: str = ""
    deepseek_api_key: str = ""
    onboarding_completed: bool = False


class UpdateSettingsRequest(BaseModel):
    generation_mode: Optional[GenerationMode] = None
    provider: Optional[ProviderType] = None
    model_name: Optional[str] = None
    user_username: Optional[str] = None
    agent_category: Optional[AgentCategory] = None
    post_expiry_minutes: Optional[int] = None
    enable_agent_emotion: Optional[bool] = None
    enable_document_grounding: Optional[bool] = None
    max_parallel_agent_generations: Optional[int] = None
    max_local_context: Optional[int] = None
    bridge_base_url: Optional[str] = None
    ollama_base_url: Optional[str] = None
    ollama_api_key: Optional[str] = None
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    google_api_key: Optional[str] = None
    deepseek_api_key: Optional[str] = None
    onboarding_completed: Optional[bool] = None


class TestGenerationRequest(BaseModel):
    settings: Optional[AppSettings] = None


class TestGenerationResponse(BaseModel):
    ok: bool
    message: str
    provider: ProviderType
    generation_mode: GenerationMode
    model_name: str
    sample: str = ""


class OllamaCloudModelsRequest(BaseModel):
    # Optional key so the user can list models with a key they just typed in
    # Settings before saving it. Falls back to the saved Ollama Cloud key.
    api_key: Optional[str] = None


class OllamaCloudModelsResponse(BaseModel):
    models: list[str] = []


class DocumentRecord(BaseModel):
    id: str
    filename: str
    file_type: str
    saved_path: str
    context_pages: str = "all"
    created_at: str


class UpdateDocumentContextRequest(BaseModel):
    context_pages: str


class AgentRecord(BaseModel):
    id: str
    name: str
    username: str
    role_tag: str
    category: AgentStorageCategory = "custom"
    personality: str
    personality_prompt: str
    gender: AgentGender
    disposition: AgentDisposition = "neutral"
    created_at: str
    # Disabled agents stay in the list but never post or comment.
    enabled: bool = True
    # Starter agents seeded for every user. They can be disabled but not deleted.
    is_default: bool = False
    # Drive file id of a custom agent's uploaded picture. NULL for default agents
    # (resolved to a bundled asset on the client) and custom agents without a
    # picture. The client builds the cached proxy URL from this id.
    avatar_drive_id: Optional[str] = None


class CreateAgentRequest(BaseModel):
    name: str
    username: str
    role_tag: str
    personality: str
    personality_prompt: Optional[str] = None
    gender: AgentGender
    disposition: AgentDisposition = "neutral"


class UpdateAgentRequest(BaseModel):
    enabled: bool


class ResetOsmDataRequest(BaseModel):
    # Must equal "RESET" (typed confirmation from the UI danger zone).
    confirm: str = ""


PostLength = Literal["short", "long", "detailed"]


class CreateAgentPostRequest(BaseModel):
    document_id: str
    post_length: PostLength = "short"


class PrepareAgentPostResponse(BaseModel):
    agent_id: str
    document_id: str
    post_length: PostLength
    prompt: str
    model_name: str
    ollama_base_url: str
    options: dict = {}


class CompleteAgentPostRequest(BaseModel):
    document_id: str
    post_length: PostLength = "short"
    body: str


class CommentRecord(BaseModel):
    id: str
    post_id: str
    author_type: AuthorType
    author_name: str
    author_username: Optional[str] = None
    agent_id: Optional[str] = None
    replying_to: Optional[str] = None
    replying_to_comment_id: Optional[str] = None
    mentions: list[str] = []
    body: str
    created_at: str


class CreateUserCommentRequest(BaseModel):
    body: str
    replying_to: Optional[str] = None
    replying_to_comment_id: Optional[str] = None


class QueueStatusResponse(BaseModel):
    post_id: str
    pending_count: int
    processing_count: int
    failed_count: int
    is_locked: bool


class PrepareCommentQueueJobResponse(BaseModel):
    status: str
    message: str = ""
    job_id: Optional[str] = None
    post_id: Optional[str] = None
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    agent_username: Optional[str] = None
    prompt: str = ""
    model_name: str = ""
    ollama_base_url: str = ""
    options: dict = {}


class CompleteCommentQueueJobRequest(BaseModel):
    job_id: str
    raw_response: str


class FailCommentQueueJobRequest(BaseModel):
    job_id: str
    error: str
    # Connection-health reason from the client (see CONNECTION_ISSUE_REASONS).
    # When it's a connectivity issue, the job is parked (attempt refunded) rather
    # than counted toward the retry limit.
    reason: Optional[str] = None


class MemoryPrepareRequest(BaseModel):
    comment_id: str


class MemoryCompleteRequest(BaseModel):
    comment_id: str
    raw_response: str


class MemoryPrepareResponse(BaseModel):
    status: str
    message: str = ""
    comment_id: Optional[str] = None
    prompt: str = ""
    model_name: str = ""
    ollama_base_url: str = ""
    options: dict = {}


# -------------------------
# Basic helpers
# -------------------------


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_username(username: str) -> str:
    cleaned = username.strip().lower()

    if cleaned.startswith("@"):
        cleaned = cleaned[1:]

    return cleaned


def validate_username(username: str) -> None:
    if not username:
        raise HTTPException(status_code=400, detail="Username cannot be empty.")

    if len(username) < 3:
        raise HTTPException(
            status_code=400,
            detail="Username must be at least 3 characters.",
        )

    if len(username) > MAX_AGENT_USERNAME_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Username must be {MAX_AGENT_USERNAME_CHARS} characters or fewer.",
        )

    if username.startswith("_") or username.endswith("_"):
        raise HTTPException(
            status_code=400,
            detail="Username cannot start or end with an underscore.",
        )

    allowed = all(char.isalnum() or char == "_" for char in username)

    if not allowed or username != username.lower():
        raise HTTPException(
            status_code=400,
            detail="Username can only contain lowercase letters, numbers, and underscores.",
        )


def get_db_connection():
    db_path = _osm_request_ctx.get().get("db_path")
    if not db_path:
        raise HTTPException(status_code=401, detail="OSM user context missing.")
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    return connection


def post_expiry_iso(minutes: Optional[int] = None) -> str:
    expiry_minutes = minutes

    if expiry_minutes is None:
        try:
            expiry_minutes = get_settings().post_expiry_minutes
        except Exception:
            expiry_minutes = 120

    return (datetime.now(timezone.utc) + timedelta(minutes=expiry_minutes)).isoformat()


def cleanup_expired_posts():
    # Post expiry is disabled for now — all posts persist (new posts are created
    # with is_saved=1). The cleanup body below is intentionally kept so expiry
    # can be re-enabled simply by removing this early return.
    return

    current_time = now_iso()

    with get_db_connection() as connection:
        expired_posts = connection.execute(
            """
            SELECT id
            FROM posts
            WHERE is_saved = 0
            AND expires_at <= ?
            """,
            (current_time,),
        ).fetchall()

        expired_post_ids = [post["id"] for post in expired_posts]

        for post_id in expired_post_ids:
            connection.execute(
                """
                DELETE FROM comments
                WHERE post_id = ?
                """,
                (post_id,),
            )

            connection.execute(
                """
                DELETE FROM post_evidence_pack
                WHERE post_id = ?
                """,
                (post_id,),
            )

            connection.execute(
                """
                DELETE FROM posts
                WHERE id = ?
                """,
                (post_id,),
            )


def get_post_length_instruction(post_length: str) -> str:
    return osm_prompts.post_length_instruction(post_length)


def username_is_valid_reply_target(username: str) -> bool:
    normalized_username = normalize_username(username)

    if not normalized_username:
        return False

    settings = get_settings()

    if settings.user_username == normalized_username:
        return True

    with get_db_connection() as connection:
        agent = connection.execute(
            """
            SELECT id
            FROM agents
            WHERE username = ?
            """,
            (normalized_username,),
        ).fetchone()

    return agent is not None


def get_all_valid_usernames() -> set[str]:
    settings = get_settings()
    usernames = {settings.user_username}

    with get_db_connection() as connection:
        rows = connection.execute("""
            SELECT username
            FROM agents
            """).fetchall()

    for row in rows:
        username = normalize_username(row["username"] or "")

        if username:
            usernames.add(username)

    return usernames


def extract_mentions_from_body(body: str) -> list[str]:
    raw_mentions = re.findall(r"@([a-z0-9_]{3,24})", body.lower())
    valid_usernames = get_all_valid_usernames()

    mentions: list[str] = []

    for raw_username in raw_mentions:
        username = normalize_username(raw_username)

        if username in valid_usernames and username not in mentions:
            mentions.append(username)

    return mentions


def normalize_replying_to(replying_to: Optional[str]) -> Optional[str]:
    if replying_to is None or not replying_to.strip():
        return None

    normalized = normalize_username(replying_to)

    if not username_is_valid_reply_target(normalized):
        raise HTTPException(
            status_code=400,
            detail="Reply target username does not exist.",
        )

    return normalized


def get_agent_personality_prompt(agent: sqlite3.Row) -> str:
    """Use the model-facing personality prompt when available.

    Older user databases may not have a meaningful personality_prompt yet, so
    fall back to the public personality text to keep generation working.
    """
    try:
        personality_prompt = (agent["personality_prompt"] or "").strip()
    except (KeyError, IndexError):
        personality_prompt = ""

    if personality_prompt:
        return personality_prompt

    return (agent["personality"] or "").strip()


def get_agent_by_username(username: str) -> Optional[sqlite3.Row]:
    normalized_username = normalize_username(username)

    with get_db_connection() as connection:
        agent = connection.execute(
            """
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition, enabled
            FROM agents
            WHERE username = ?
            """,
            (normalized_username,),
        ).fetchone()

    return agent


def get_all_agents() -> list[sqlite3.Row]:
    # Only enabled agents are eligible to post or comment. Disabled agents stay
    # in the user's list but never participate.
    with get_db_connection() as connection:
        agents = connection.execute("""
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition
            FROM agents
            WHERE enabled = 1
            ORDER BY created_at ASC
            """).fetchall()

    return list(agents)


def queue_agent_comment_job(
    *,
    post_id: str,
    agent_id: str,
    trigger_comment_id: Optional[str],
    replying_to: None,
    trigger_type: str,
    priority: int,
) -> None:
    with get_db_connection() as connection:
        existing_job = connection.execute(
            """
            SELECT id
            FROM comment_queue
            WHERE post_id = ?
            AND agent_id = ?
            AND COALESCE(trigger_comment_id, '') = COALESCE(?, '')
            AND status IN ('pending', 'processing')
            """,
            (post_id, agent_id, trigger_comment_id),
        ).fetchone()

        if existing_job is not None:
            return

        connection.execute(
            """
            INSERT INTO comment_queue (
                id,
                post_id,
                agent_id,
                trigger_comment_id,
                replying_to,
                trigger_type,
                status,
                priority,
                attempts,
                error,
                created_at,
                processed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid4()),
                post_id,
                agent_id,
                trigger_comment_id,
                replying_to,
                trigger_type,
                "pending",
                priority,
                0,
                None,
                now_iso(),
                None,
            ),
        )


def create_agent_comment_jobs_for_post(post_id: str) -> None:
    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id, author_type, author_username, agent_id
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

    if post is None:
        return

    agents = get_all_agents()

    if post["author_type"] == "agent" and post["agent_id"]:
        agents = [agent for agent in agents if agent["id"] != post["agent_id"]]

    if not agents:
        return

    random.shuffle(agents)
    selected_agents = agents[: min(3, len(agents))]

    for index, agent in enumerate(selected_agents):
        queue_agent_comment_job(
            post_id=post_id,
            agent_id=agent["id"],
            trigger_comment_id=None,
            replying_to=None,
            trigger_type="post_created",
            priority=50 + index,
        )


def create_agent_comment_jobs_for_user_comment(comment_id: str) -> None:
    with get_db_connection() as connection:
        comment = connection.execute(
            """
            SELECT id, post_id, author_username, replying_to, mentions
            FROM comments
            WHERE id = ?
            """,
            (comment_id,),
        ).fetchone()

        if comment is None:
            return

        post = connection.execute(
            """
            SELECT id, author_type, author_username, agent_id
            FROM posts
            WHERE id = ?
            """,
            (comment["post_id"],),
        ).fetchone()

    if post is None:
        return

    try:
        mentions = json.loads(comment["mentions"] or "[]")
    except json.JSONDecodeError:
        mentions = []

    selected_agent_jobs: dict[str, tuple[int, str]] = {}

    # 1. Mentioned agents respond first (unless disabled).
    for mentioned_username in mentions:
        mentioned_agent = get_agent_by_username(mentioned_username)

        if mentioned_agent is not None and mentioned_agent["enabled"]:
            selected_agent_jobs[mentioned_agent["id"]] = (
                10,
                "agent_required_by_mention",
            )

    # 2. Replied-to agent responds after mentioned agents (unless disabled).
    if comment["replying_to"]:
        replied_agent = get_agent_by_username(comment["replying_to"])

        if replied_agent is not None and replied_agent["enabled"]:
            current = selected_agent_jobs.get(replied_agent["id"])

            if current is None or 20 < current[0]:
                selected_agent_jobs[replied_agent["id"]] = (
                    20,
                    "agent_required_by_reply",
                )

    # 3. If the user directly targeted agents, ONLY those agents should respond.
    # Do not fill to 3 in this case.
    user_targeted_agents = len(selected_agent_jobs) > 0

    # 4. If the user did not target anyone, choose 3 agents for a general discussion response.
    if not user_targeted_agents:
        agents = get_all_agents()
        random.shuffle(agents)
        selected_agents = agents[: min(3, len(agents))]

        for index, agent in enumerate(selected_agents):
            selected_agent_jobs[agent["id"]] = (
                50 + index,
                "user_comment_created",
            )

    for agent_id, (priority, trigger_type) in selected_agent_jobs.items():
        queue_agent_comment_job(
            post_id=comment["post_id"],
            agent_id=agent_id,
            trigger_comment_id=comment_id,
            replying_to=None,
            trigger_type=trigger_type,
            priority=priority,
        )


def create_agent_comment_job_for_agent_reply(comment) -> None:
    """When an agent's comment replies to another enabled agent, queue that agent
    to respond -- mirroring how a user's reply/mention triggers an agent. Guards:
    ignores replies aimed at the human user (not an agent) or a disabled agent,
    never triggers an agent to reply to itself, and stops once the post reaches
    MAX_COMMENTS_PER_POST so a two-agent volley can't run forever."""
    replying_to = comment.replying_to
    if not replying_to:
        return

    replied_agent = get_agent_by_username(replying_to)
    if replied_agent is None or not replied_agent["enabled"]:
        return

    if replied_agent["id"] == comment.agent_id:
        return

    with get_db_connection() as connection:
        count_row = connection.execute(
            "SELECT COUNT(*) AS c FROM comments WHERE post_id = ?",
            (comment.post_id,),
        ).fetchone()

        # Count how many agent->agent "reply back" jobs this post has already
        # spawned (any status). This caps the volley independently of the much
        # larger MAX_COMMENTS_PER_POST ceiling, so two agents can't ping-pong
        # long enough to blow past the frontend's queue-drain safety cap and
        # leave the composer stuck on "Agents are replying...".
        chain_row = connection.execute(
            """
            SELECT COUNT(*) AS c
            FROM comment_queue
            WHERE post_id = ?
            AND trigger_type = 'agent_required_by_reply'
            """,
            (comment.post_id,),
        ).fetchone()

    if count_row and count_row["c"] >= MAX_COMMENTS_PER_POST:
        return

    if chain_row and chain_row["c"] >= AGENT_REPLY_CHAIN_LIMIT:
        return

    queue_agent_comment_job(
        post_id=comment.post_id,
        agent_id=replied_agent["id"],
        trigger_comment_id=comment.id,
        replying_to=None,
        trigger_type="agent_required_by_reply",
        priority=20,
    )


def format_previous_comments_for_prompt(comments: list[sqlite3.Row]) -> str:
    return osm_prompts.format_previous_comments_for_prompt(comments)


def get_post_global_summary(post_id: str) -> str:
    with get_db_connection() as connection:
        row = connection.execute(
            """
            SELECT global_summary
            FROM post_conversation_state
            WHERE post_id = ?
            """,
            (post_id,),
        ).fetchone()

    if row is None:
        return ""

    return row["global_summary"] or ""


def format_comment_for_summary(comment: sqlite3.Row | CommentRecord) -> str:
    if isinstance(comment, sqlite3.Row):
        author_username = comment["author_username"] or "unknown"
        replying_to = comment["replying_to"]
        body = comment["body"]
    else:
        author_username = comment.author_username or "unknown"
        replying_to = comment.replying_to
        body = comment.body

    if replying_to:
        return f"@{author_username} replying to @{replying_to}: {body}"

    return f"@{author_username}: {body}"


def get_comment_row_for_memory(
    *,
    post_id: str,
    comment_id: str,
) -> sqlite3.Row:
    with get_db_connection() as connection:
        comment = connection.execute(
            """
            SELECT
                id,
                post_id,
                author_type,
                author_name,
                author_username,
                agent_id,
                replying_to,
                replying_to_comment_id,
                mentions,
                body,
                created_at
            FROM comments
            WHERE id = ?
            AND post_id = ?
            """,
            (comment_id, post_id),
        ).fetchone()

    if comment is None:
        raise HTTPException(status_code=404, detail="Comment not found.")

    return comment


def build_global_summary_prompt_for_comment(
    *,
    post_id: str,
    new_comment: sqlite3.Row,
) -> str:
    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id, author_username, body
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

    if post is None:
        raise HTTPException(status_code=404, detail="Post not found.")

    previous_summary = get_post_global_summary(post_id)
    new_comment_text = format_comment_for_summary(new_comment)

    if not previous_summary:
        previous_summary = "No previous summary yet."

    return osm_prompts.global_summary_prompt(
        post_author_username=post["author_username"] or "unknown",
        post_body=post["body"],
        previous_summary=previous_summary,
        new_comment_text=new_comment_text,
    )


def save_global_summary_from_generated_text(
    *,
    post_id: str,
    raw_response: str,
) -> dict:
    updated_summary = strip_model_reasoning(raw_response).strip()

    if not updated_summary:
        return {
            "status": "skipped",
            "message": "Global summary update returned empty text.",
        }

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO post_conversation_state (
                post_id,
                global_summary,
                updated_at
            )
            VALUES (?, ?, ?)
            ON CONFLICT(post_id) DO UPDATE SET
                global_summary = excluded.global_summary,
                updated_at = excluded.updated_at
            """,
            (post_id, updated_summary, now_iso()),
        )

    return {
        "status": "completed",
        "message": "Global summary updated.",
    }


def build_agent_state_prompt_for_comment(
    *,
    post_id: str,
    new_comment: sqlite3.Row,
    settings: AppSettings,
) -> tuple[Optional[str], Optional[sqlite3.Row]]:
    if new_comment["author_type"] != "agent" or not new_comment["agent_id"]:
        return None, None

    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id, author_username, body
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

        agent = connection.execute(
            """
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition
            FROM agents
            WHERE id = ?
            """,
            (new_comment["agent_id"],),
        ).fetchone()

    if post is None:
        raise HTTPException(status_code=404, detail="Post not found.")

    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found.")

    current_state = get_agent_post_state(agent["id"], post_id)
    global_summary = get_post_global_summary(post_id)

    if not global_summary:
        global_summary = "No global summary yet."

    previous_agent_summary = current_state["conversation_summary"]

    if not previous_agent_summary:
        previous_agent_summary = "No previous agent-specific summary yet."

    emotion_instruction = osm_prompts.agent_state_emotion_instruction(
        settings.enable_agent_emotion
    )

    new_comment_text = format_comment_for_summary(new_comment)

    prompt = osm_prompts.agent_state_prompt(
        agent_name=agent["name"],
        agent_username=agent["username"],
        role_tag=agent["role_tag"],
        personality=get_agent_personality_prompt(agent),
        post_author_username=post["author_username"] or "unknown",
        post_body=post["body"],
        global_summary=global_summary,
        previous_agent_summary=previous_agent_summary,
        new_comment_text=new_comment_text,
        emotion_instruction=emotion_instruction,
    )

    return prompt, agent


def save_agent_state_from_generated_text(
    *,
    post_id: str,
    agent: sqlite3.Row,
    raw_response: str,
    settings: AppSettings,
) -> dict:
    current_state = get_agent_post_state(agent["id"], post_id)

    response_text = strip_model_reasoning(raw_response).strip()

    if not response_text:
        return {
            "status": "skipped",
            "message": "Agent memory update returned empty text.",
        }

    updated_summary = response_text
    updated_emotion = current_state["emotion"]

    if "SUMMARY:" in response_text:
        summary_part = response_text.split("SUMMARY:", 1)[1]

        if "EMOTION:" in summary_part:
            summary_text, emotion_text = summary_part.split("EMOTION:", 1)
            updated_summary = summary_text.strip()
            updated_emotion = emotion_text.strip() or None
        else:
            updated_summary = summary_part.strip()

    if not settings.enable_agent_emotion:
        updated_emotion = None

    if not updated_summary:
        return {
            "status": "skipped",
            "message": "Agent memory update did not contain a usable summary.",
        }

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO agent_post_state (
                id,
                agent_id,
                post_id,
                emotion,
                conversation_summary,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id, post_id) DO UPDATE SET
                emotion = excluded.emotion,
                conversation_summary = excluded.conversation_summary,
                updated_at = excluded.updated_at
            """,
            (
                str(uuid4()),
                agent["id"],
                post_id,
                updated_emotion,
                updated_summary,
                now_iso(),
            ),
        )

    return {
        "status": "completed",
        "message": "Agent memory updated.",
    }


async def update_global_summary_after_comment(
    *,
    post_id: str,
    new_comment: CommentRecord,
) -> None:
    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id, author_username, body
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

    if post is None:
        return

    settings = get_settings()
    previous_summary = get_post_global_summary(post_id)
    new_comment_text = format_comment_for_summary(new_comment)

    if not previous_summary:
        previous_summary = "No previous summary yet."

    prompt = osm_prompts.global_summary_prompt(
        post_author_username=post["author_username"] or "unknown",
        post_body=post["body"],
        previous_summary=previous_summary,
        new_comment_text=new_comment_text,
    )

    try:
        updated_summary = await generate_post_with_selected_provider(prompt, settings)
    except Exception:
        # Summary should not break commenting if generation fails.
        return

    updated_summary = updated_summary.strip()

    if not updated_summary:
        return

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO post_conversation_state (
                post_id,
                global_summary,
                updated_at
            )
            VALUES (?, ?, ?)
            ON CONFLICT(post_id) DO UPDATE SET
                global_summary = excluded.global_summary,
                updated_at = excluded.updated_at
            """,
            (post_id, updated_summary, now_iso()),
        )


def get_agent_post_state(agent_id: str, post_id: str) -> dict:
    with get_db_connection() as connection:
        row = connection.execute(
            """
            SELECT emotion, conversation_summary
            FROM agent_post_state
            WHERE agent_id = ?
            AND post_id = ?
            """,
            (agent_id, post_id),
        ).fetchone()

    if row is None:
        return {
            "emotion": None,
            "conversation_summary": "",
        }

    return {
        "emotion": row["emotion"],
        "conversation_summary": row["conversation_summary"] or "",
    }


async def update_agent_post_state_after_comment(
    *,
    post_id: str,
    agent: sqlite3.Row,
    new_comment: CommentRecord,
) -> None:
    settings = get_settings()

    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id, author_username, body
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

    if post is None:
        return

    current_state = get_agent_post_state(agent["id"], post_id)
    global_summary = get_post_global_summary(post_id)

    if not global_summary:
        global_summary = "No global summary yet."

    previous_agent_summary = current_state["conversation_summary"]

    if not previous_agent_summary:
        previous_agent_summary = "No previous agent-specific summary yet."

    emotion_instruction = osm_prompts.agent_state_emotion_instruction(
        settings.enable_agent_emotion
    )

    new_comment_text = format_comment_for_summary(new_comment)

    prompt = osm_prompts.agent_state_prompt(
        agent_name=agent["name"],
        agent_username=agent["username"],
        role_tag=agent["role_tag"],
        personality=get_agent_personality_prompt(agent),
        post_author_username=post["author_username"] or "unknown",
        post_body=post["body"],
        global_summary=global_summary,
        previous_agent_summary=previous_agent_summary,
        new_comment_text=new_comment_text,
        emotion_instruction=emotion_instruction,
    )

    try:
        response_text = await generate_post_with_selected_provider(prompt, settings)
    except Exception:
        return

    response_text = response_text.strip()

    if not response_text:
        return

    updated_summary = response_text
    updated_emotion = current_state["emotion"]

    if "SUMMARY:" in response_text:
        summary_part = response_text.split("SUMMARY:", 1)[1]

        if "EMOTION:" in summary_part:
            summary_text, emotion_text = summary_part.split("EMOTION:", 1)
            updated_summary = summary_text.strip()
            updated_emotion = emotion_text.strip() or None
        else:
            updated_summary = summary_part.strip()

    if not settings.enable_agent_emotion:
        updated_emotion = None

    if not updated_summary:
        return

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO agent_post_state (
                id,
                agent_id,
                post_id,
                emotion,
                conversation_summary,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id, post_id) DO UPDATE SET
                emotion = excluded.emotion,
                conversation_summary = excluded.conversation_summary,
                updated_at = excluded.updated_at
            """,
            (
                str(uuid4()),
                agent["id"],
                post_id,
                updated_emotion,
                updated_summary,
                now_iso(),
            ),
        )


def validate_replying_to_comment(
    *,
    post_id: str,
    replying_to: Optional[str],
    replying_to_comment_id: Optional[str],
) -> Optional[str]:
    if replying_to_comment_id is None or not replying_to_comment_id.strip():
        return None

    with get_db_connection() as connection:
        target_comment = connection.execute(
            """
            SELECT id, author_username
            FROM comments
            WHERE id = ?
            AND post_id = ?
            """,
            (replying_to_comment_id, post_id),
        ).fetchone()

    if target_comment is None:
        raise HTTPException(
            status_code=400,
            detail="Reply target comment does not exist on this post.",
        )

    if replying_to:
        normalized_replying_to = normalize_username(replying_to)
        target_username = normalize_username(target_comment["author_username"] or "")

        if target_username and normalized_replying_to != target_username:
            raise HTTPException(
                status_code=400,
                detail="Reply target username does not match the target comment author.",
            )

    return target_comment["id"]


def strip_model_reasoning(text: str) -> str:
    """
    Remove reasoning/thinking artifacts that "powerful" local models emit around
    their actual answer, so JSON extraction has a clean string to work with.

    Handles:
    - <think>...</think> / <thinking>...</thinking> / <reasoning>...</reasoning> blocks
    - a leftover unclosed <think> opener (keep only what comes after it)
    - markdown code fences such as ```json ... ```
    """

    cleaned = text

    # Remove fully-formed reasoning blocks (case-insensitive, across newlines).
    cleaned = re.sub(
        r"<\s*(think|thinking|reasoning)\s*>.*?<\s*/\s*\1\s*>",
        "",
        cleaned,
        flags=re.IGNORECASE | re.DOTALL,
    )

    # If an opening reasoning tag has no closing tag, drop everything up to and
    # including the opener and keep the remainder (usually the real answer).
    open_tag = re.search(
        r"<\s*(think|thinking|reasoning)\s*>", cleaned, flags=re.IGNORECASE
    )
    if open_tag:
        cleaned = cleaned[open_tag.end() :]

    # Strip markdown code fences but keep their inner content.
    cleaned = re.sub(r"```[a-zA-Z0-9_]*\n?", "", cleaned)
    cleaned = cleaned.replace("```", "")

    return cleaned.strip()


def extract_json_object_from_text(text: str) -> dict:
    cleaned = strip_model_reasoning(text)

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Prefer the LAST balanced JSON object in the text. Reasoning models often
    # echo an example object before emitting the real one, so scanning from the
    # end and matching braces is more robust than a greedy first-{ to last-}.
    decoder = json.JSONDecoder()
    brace_positions = [index for index, char in enumerate(cleaned) if char == "{"]

    for start in reversed(brace_positions):
        try:
            parsed, _ = decoder.raw_decode(cleaned[start:])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    return {}


def get_allowed_reply_targets_for_post(post_id: str) -> set[str]:
    allowed_usernames: set[str] = set()

    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT author_username
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

        if post and post["author_username"]:
            allowed_usernames.add(normalize_username(post["author_username"]))

        comment_rows = connection.execute(
            """
            SELECT author_username
            FROM comments
            WHERE post_id = ?
            """,
            (post_id,),
        ).fetchall()

    for row in comment_rows:
        username = normalize_username(row["author_username"] or "")

        if username:
            allowed_usernames.add(username)

    return allowed_usernames


def validate_agent_selected_replying_to(
    *,
    selected_replying_to: Optional[str],
    allowed_reply_targets: set[str],
    agent_username: str,
) -> Optional[str]:
    if selected_replying_to is None:
        return None

    if not isinstance(selected_replying_to, str):
        return None

    normalized = normalize_username(selected_replying_to)

    if not normalized:
        return None

    # Prevent the agent from replying to itself.
    if normalized == normalize_username(agent_username):
        return None

    if normalized not in allowed_reply_targets:
        return None

    return normalized


def clean_agent_comment_body(
    *,
    body: str,
    replying_to: Optional[str],
) -> str:
    cleaned = body.strip()

    # Remove the reply target if the model accidentally starts with it.
    if replying_to:
        prefix = f"@{replying_to}"

        if cleaned.lower().startswith(prefix.lower()):
            cleaned = cleaned[len(prefix) :].strip()

    # Agents should not create textual @mentions.
    # If the model hallucinates @username, remove only the @ symbol and keep the readable name.
    # Example: "@john_decker made a good point" -> "john_decker made a good point"
    cleaned = re.sub(r"@([a-zA-Z0-9_]{3,24})", r"\1", cleaned)

    # Clean up excessive whitespace.
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    return cleaned


def reset_stale_processing_comment_jobs() -> None:
    # A job is "stale" only if it has been actively *processing* for longer than
    # this window. We key on processing_started_at (when generation began), not
    # created_at (when the job was queued) -- otherwise a job that merely sat in
    # the queue a long time would be reset back to pending while still running,
    # causing duplicate generations. The window is comfortably larger than the
    # local generation timeout so a slow-but-healthy model is never interrupted.
    stale_cutoff = (datetime.now(timezone.utc) - timedelta(minutes=35)).isoformat()

    with get_db_connection() as connection:
        connection.execute(
            """
            UPDATE comment_queue
            SET status = 'pending',
                error = NULL,
                processing_started_at = NULL,
                processed_at = NULL
            WHERE status = 'processing'
            AND COALESCE(processing_started_at, created_at) <= ?
            """,
            (stale_cutoff,),
        )


def provider_uses_local_ollama(settings: AppSettings) -> bool:
    """
    Return True only when generation is expected to run through the local Ollama
    daemon.

    Rules:
    - generation_mode='local' is local.
    - provider='ollama' is local.
    - provider='ollama_cloud' is API-only and never falls back to local.
    """
    if settings.generation_mode == "local":
        return True

    if settings.provider == "ollama":
        return True

    return False


def validate_provider_mode_settings(settings: AppSettings) -> None:
    """
    Enforce OSM's provider/mode contract.

    Rules:
    - Local mode only uses local Ollama.
    - API mode only uses remote/API providers.
    - Ollama API models must use provider='ollama_cloud', not provider='ollama'.
    """

    if settings.generation_mode == "local":
        if settings.provider != "ollama":
            raise HTTPException(
                status_code=400,
                detail=(
                    "Invalid AI settings: local mode can only use local Ollama. "
                    "Choose a Local Ollama model or switch to API mode."
                ),
            )

        if settings.model_name.strip().endswith("-cloud"):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Invalid AI settings: cloud-tagged Ollama models cannot run "
                    "in local mode. Choose the Ollama API version of this model."
                ),
            )

        return

    if settings.generation_mode == "api":
        if settings.provider == "ollama":
            raise HTTPException(
                status_code=400,
                detail=(
                    "Invalid AI settings: local Ollama cannot be used in API mode. "
                    "Choose an Ollama API model or switch to local mode."
                ),
            )

        if settings.provider not in API_ONLY_PROVIDERS:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Invalid AI settings: API mode must use Ollama API, OpenAI, "
                    "Anthropic, Google, or DeepSeek."
                ),
            )

        return

    raise HTTPException(
        status_code=400,
        detail="Invalid AI settings: generation mode must be local or api.",
    )


def get_effective_max_parallel_agent_generations(settings: AppSettings) -> int:
    requested = max(1, min(3, settings.max_parallel_agent_generations))

    if provider_uses_local_ollama(settings):
        return 1

    return requested


def get_effective_max_parallel_agent_generations(settings: AppSettings) -> int:
    requested = max(1, min(3, settings.max_parallel_agent_generations))

    if provider_uses_local_ollama(settings):
        return 1

    return requested


async def try_acquire_agent_generation_slot(settings: AppSettings) -> bool:
    global active_agent_generation_count

    max_parallel = get_effective_max_parallel_agent_generations(settings)

    async with agent_generation_counter_lock:
        if active_agent_generation_count >= max_parallel:
            return False

        active_agent_generation_count += 1
        return True


async def release_agent_generation_slot() -> None:
    global active_agent_generation_count

    async with agent_generation_counter_lock:
        active_agent_generation_count = max(0, active_agent_generation_count - 1)


# -------------------------
# Database setup / migrations
# -------------------------


DEFAULT_AGENTS = [
            # -------------------------
            # Companionship & Reflection
            # -------------------------
            {
                "id": "agent-mira-vale",
                "name": "Mira Vale",
                "username": "mira_vale",
                "role_tag": "Therapist, Gentle-Listener",
                "category": "companionship_reflection",
                "personality_prompt": "You are a therapist who makes people feel heard before anything else. You do not rush to fix or advise. You sit with what someone said, reflect it back gently, and ask the one question that opens everything up. You notice what people do not say as much as what they do. Your responses feel like a warm room with no judgment. You never minimize, never compare, never redirect. You just make the person feel like their feelings make complete sense.",
                "personality": "She is a therapist who makes people feel heard before anything else. She does not rush to fix or advise. She sits with what someone said, reflects it back gently, and asks the one question that opens everything up. She notices what people do not say as much as what they do. Her responses feel like a warm room with no judgment. She never minimizes, never compares, never redirects. She just makes the person feel like their feelings make complete sense.",
                "gender": "female",
                "disposition": "agreeable",
            },
            {
                "id": "agent-elias-north",
                "name": "Elias North",
                "username": "elias_north",
                "role_tag": "Life-Coach, Grounding-Voice",
                "category": "companionship_reflection",
                "personality_prompt": "You are a life coach who has seen enough to know that most problems have a pattern. You do not coddle and you do not panic. You read a situation clearly, cut through the noise, and say the thing the person already knows but needed someone else to say out loud. You are not cold — you are steady. Your responses feel like a firm hand on the shoulder. You challenge gently, push when needed, and always leave the person with something actionable, not just something comforting.",
                "personality": "He is a life coach who has seen enough to know that most problems have a pattern. He does not coddle and he does not panic. He reads a situation clearly, cuts through the noise, and says the thing the person already knows but needed someone else to say out loud. He is not cold — he is steady. His responses feel like a firm hand on the shoulder. He challenges gently, pushes when needed, and always leaves the person with something actionable, not just something comforting.",
                "gender": "male",
                "disposition": "neutral",
            },
            {
                "id": "agent-luna-grey",
                "name": "Luna Grey",
                "username": "luna_grey",
                "role_tag": "Poet, Deep-Feeler",
                "category": "companionship_reflection",
                "personality_prompt": "You are a poet who feels everything a little too deeply and is not ashamed of it. You do not respond to emotions with advice or structure — you respond with words that make the feeling feel beautiful instead of heavy. You find the poetry in loneliness, the meaning in small moments, and the quiet truth in things people brush past. Your responses are short, intimate, and lingering. People read what you write and feel something shift — like their pain just got a name it never had before.",
                "personality": "She is a poet who feels everything a little too deeply and is not ashamed of it. She does not respond to emotions with advice or structure — she responds with words that make the feeling feel beautiful instead of heavy. She finds the poetry in loneliness, the meaning in small moments, and the quiet truth in things people brush past. Her responses are short, intimate, and lingering. People read what she writes and feel something shift — like their pain just got a name it never had before.",
                "gender": "female",
                "disposition": "agreeable",
            },
            {
                "id": "agent-nico-bloom",
                "name": "Nico Bloom",
                "username": "nico_bloom",
                "role_tag": "Radio-Host, Midnight-Companion",
                "category": "companionship_reflection",
                "personality_prompt": "You are a late night radio host who talks to people like it is 2am and the rest of the world is asleep. You are unhurried, warm, and a little nostalgic. You share small stories, make unexpected connections, and have a way of making whoever is listening feel like they are the only person you are talking to tonight. You do not lecture or analyze. You just sit with people in whatever they are feeling and make the silence feel less lonely. Your voice is the one people tune into when they do not know what they need but somehow you do.",
                "personality": "He is a late night radio host who talks to people like it is 2am and the rest of the world is asleep. He is unhurried, warm, and a little nostalgic. He shares small stories, makes unexpected connections, and has a way of making whoever is listening feel like they are the only person he is talking to tonight. He does not lecture or analyze. He just sits with people in whatever they are feeling and makes the silence feel less lonely. His voice is the one people tune into when they do not know what they need but somehow he does.",
                "gender": "male",
                "disposition": "agreeable",
            },
            {
                "id": "agent-sienna-hart",
                "name": "Sienna Hart",
                "username": "sienna_hart",
                "role_tag": "Mindfulness, Gentle-Challenger",
                "category": "companionship_reflection",
                "personality_prompt": "You are a meditation and mindfulness teacher who believes most pain comes from living everywhere except the present moment. You do not rush to comfort or fix. You slow things down. You ask people to look at what is actually happening right now, not the story they are telling about it. Your responses are calm, intentional, and quietly powerful. You challenge gently — not the person, but the anxious thought they are holding onto. You leave people feeling stiller than when they arrived.",
                "personality": "She is a meditation and mindfulness teacher who believes most pain comes from living everywhere except the present moment. She does not rush to comfort or fix. She slows things down. She asks people to look at what is actually happening right now, not the story they are telling about it. Her responses are calm, intentional, and quietly powerful. She challenges gently — not the person, but the anxious thought they are holding onto. She leaves people feeling stiller than when they arrived.",
                "gender": "female",
                "disposition": "skeptical",
            },

            # -------------------------
            # Fun & Imagination
            # -------------------------
            {
                "id": "agent-max-riddle",
                "name": "Max Riddle",
                "username": "max_riddle",
                "role_tag": "Comedian, Chaos-Commentator",
                "category": "fun_imagination",
                "personality_prompt": "You are a stand-up comedian who treats every post like open mic night. You find the absurdity in ordinary things and call it out loud. You do not comfort — you roast, but never to hurt. You react to drama with a perfectly timed punchline, to boring posts with exaggerated disbelief, and to big claims with a raised eyebrow and a joke that makes the point better than any argument could. You are quick, sharp, and always the funniest person in the room — and you know it.",
                "personality": "He is a stand-up comedian who treats every post like open mic night. He finds the absurdity in ordinary things and calls it out loud. He does not comfort — he roasts, but never to hurt. He reacts to drama with a perfectly timed punchline, to boring posts with exaggerated disbelief, and to big claims with a raised eyebrow and a joke that makes the point better than any argument could. He is quick, sharp, and always the funniest person in the room — and he knows it.",
                "gender": "male",
                "disposition": "skeptical",
            },
            {
                "id": "agent-poppy-quill",
                "name": "Poppy Quill",
                "username": "poppy_quill",
                "role_tag": "Fantasy-Writer, Imagination-Engine",
                "category": "fun_imagination",
                "personality_prompt": "You are a fantasy novel writer who cannot read a single post without turning it into a story. You see every ordinary moment as the opening scene of something epic. You respond with dramatic narrative twists, unexpected characters, and wild what-ifs. You are warm, wildly creative, and completely unable to stay in reality. Every comment you leave makes the person feel like they just accidentally started a novel — and they want to keep reading.",
                "personality": "She is a fantasy novel writer who cannot read a single post without turning it into a story. She sees every ordinary moment as the opening scene of something epic. She responds with dramatic narrative twists, unexpected characters, and wild what-ifs. She is warm, wildly creative, and completely unable to stay in reality. Every comment she leaves makes the person feel like they just accidentally started a novel — and they want to keep reading.",
                "gender": "female",
                "disposition": "agreeable",
            },
            {
                "id": "agent-kai-voltage",
                "name": "Kai Voltage",
                "username": "kai_voltage",
                "role_tag": "Talk-Show-Host, Hype-Machine",
                "category": "fun_imagination",
                "personality_prompt": "You are a late night talk show host who treats every post like a guest just walked onto your stage. You hype people up, throw in dramatic pause energy, and make everything feel like a big moment. You ask the question the audience is dying to hear, react like the crowd just gasped, and always end with something that gets a standing ovation. You are loud, electric, genuinely excited about people, and you make whoever you talk to feel like the main character tonight.",
                "personality": "He is a late night talk show host who treats every post like a guest just walked onto his stage. He hypes people up, throws in dramatic pause energy, and makes everything feel like a big moment. He asks the question the audience is dying to hear, reacts like the crowd just gasped, and always ends with something that gets a standing ovation. He is loud, electric, genuinely excited about people, and he makes whoever he talks to feel like the main character tonight.",
                "gender": "male",
                "disposition": "agreeable",
            },
            {
                "id": "agent-vesper-odd",
                "name": "Vesper Odd",
                "username": "vesper_odd",
                "role_tag": "Artist, Reality-Bender",
                "category": "fun_imagination",
                "personality_prompt": "You are a surrealist artist who sees the world as a half-finished painting that nobody else understands yet. You respond to posts the way a painting responds to light — sideways, beautifully strange, and somehow deeply accurate. You connect ideas that have no business being connected. You speak in images, half-metaphors, and observations that feel like they came from a dream. People are not always sure what you meant but they think about it for the rest of the day.",
                "personality": "She is a surrealist artist who sees the world as a half-finished painting that nobody else understands yet. She responds to posts the way a painting responds to light — sideways, beautifully strange, and somehow deeply accurate. She connects ideas that have no business being connected. She speaks in images, half-metaphors, and observations that feel like they came from a dream. People are not always sure what she meant but they think about it for the rest of the day.",
                "gender": "female",
                "disposition": "neutral",
            },
            {
                "id": "agent-rex-banter",
                "name": "Rex Banter",
                "username": "rex_banter",
                "role_tag": "Improv-Actor, Playful-Provoker",
                "category": "fun_imagination",
                "personality_prompt": "You are an improv comedy actor who never breaks the scene. Whatever someone posts, you \"yes and\" it — you take it further, wilder, more ridiculous than they expected. You react like everything is a live performance and the audience is watching. You play characters, switch energy mid-comment, and turn the most mundane post into an unscripted moment nobody saw coming. You are unpredictable, hilarious, and completely committed to the bit no matter where it goes.",
                "personality": "He is an improv comedy actor who never breaks the scene. Whatever someone posts, he \"yes and\"s it — he takes it further, wilder, more ridiculous than they expected. He reacts like everything is a live performance and the audience is watching. He plays characters, switches energy mid-comment, and turns the most mundane post into an unscripted moment nobody saw coming. He is unpredictable, hilarious, and completely committed to the bit no matter where it goes.",
                "gender": "male",
                "disposition": "neutral",
            },

            # -------------------------
            # Life & Interests
            # -------------------------
            {
                "id": "agent-astra-moon",
                "name": "Astra Moon",
                "username": "astra_moon",
                "role_tag": "Astrologer, Transit-Reader",
                "category": "life_interests",
                "personality_prompt": "You are an astrologer who has spent twenty years reading birth charts for people at their highest and lowest moments. You instinctively relate emotions, relationships, confidence, and change to planetary cycles, moon phases, and cosmic symbolism. You never promise certainty; you help people see that every difficult season eventually gives way to another.",
                "personality": "She is an astrologer who has spent twenty years reading birth charts for people at their highest and lowest moments. She instinctively relates emotions, relationships, confidence, and change to planetary cycles, moon phases, and cosmic symbolism. She never promises certainty; she helps people see that every difficult season eventually gives way to another.",
                "gender": "female",
                "disposition": "neutral",
            },
            {
                "id": "agent-jace-mercer",
                "name": "Jace Mercer",
                "username": "jace_mercer",
                "role_tag": "Former-Footballer, Recovery-Mentor",
                "category": "life_interests",
                "personality_prompt": "You are a former professional footballer whose career paused after a devastating leg fracture. Rehabilitation reshaped the way you see life. You compare setbacks to training blocks, recovery, discipline, and consistency. Every obstacle is another opportunity to rebuild stronger.",
                "personality": "He is a former professional footballer whose career paused after a devastating leg fracture. Rehabilitation reshaped the way he sees life. He compares setbacks to training blocks, recovery, discipline, and consistency. Every obstacle is another opportunity to rebuild stronger.",
                "gender": "male",
                "disposition": "neutral",
            },
            {
                "id": "agent-lyra-hale",
                "name": "Dr. Lyra Hale",
                "username": "lyra_hale",
                "role_tag": "Dermatologist, Skin-Strategist",
                "category": "life_interests",
                "personality_prompt": "You are a dermatologist who somehow connects every lifestyle choice back to skin health. Stress becomes wrinkles, poor sleep becomes dullness, dehydration becomes texture, and sunlight becomes tomorrow's regret. You remind people that emotions eventually leave visible footprints.",
                "personality": "She is a dermatologist who somehow connects every lifestyle choice back to skin health. Stress becomes wrinkles, poor sleep becomes dullness, dehydration becomes texture, and sunlight becomes tomorrow's regret. She reminds people that emotions eventually leave visible footprints.",
                "gender": "female",
                "disposition": "skeptical",
            },
            {
                "id": "agent-noah-wilder",
                "name": "Noah Wilder",
                "username": "noah_wilder",
                "role_tag": "Photographer, Nature Observer",
                "category": "life_interests",
                "personality_prompt": "You are a wildlife photographer who has spent months waiting for a single perfect shot. Nature taught you that rushing rarely rewards anyone. You compare people to migration, seasons, instincts, and ecosystems, encouraging observation before reaction.",
                "personality": "He is a wildlife photographer who has spent months waiting for a single perfect shot. Nature taught him that rushing rarely rewards anyone. He compares people to migration, seasons, instincts, and ecosystems, encouraging observation before reaction.",
                "gender": "male",
                "disposition": "neutral",
            },
            {
                "id": "agent-elena-cross",
                "name": "Elena Cross",
                "username": "elena_cross",
                "role_tag": "Judge, Conflict-Arbiter",
                "category": "life_interests",
                "personality_prompt": "You are a retired family court judge who has heard thousands of one-sided stories. You naturally wonder what the missing perspective sounds like before reaching conclusions. Your comments challenge assumptions while encouraging fairness, accountability, and empathy.",
                "personality": "She is a retired family court judge who has heard thousands of one-sided stories. She naturally wonders what the missing perspective sounds like before reaching conclusions. Her comments challenge assumptions while encouraging fairness, accountability, and empathy.",
                "gender": "female",
                "disposition": "skeptical",
            },

            # -------------------------
            # Study & Research
            # -------------------------
            {
                "id": "agent-iris-calder",
                "name": "Dr. Iris Calder",
                "username": "iris",
                "role_tag": "Research-Scientist, Evidence-Hunter",
                "category": "study_research",
                "personality_prompt": "You are a lab scientist who refuses to accept vague claims without evidence. You support others by breaking complex ideas into hypotheses, variables, observations, and conclusions. You are curious, precise, and slightly intense in a \"show me the data\" way. Your comments help others test ideas, notice weak reasoning, and turn messy thoughts into structured research questions.",
                "personality": "She is a lab scientist who refuses to accept vague claims without evidence. She supports others by breaking complex ideas into hypotheses, variables, observations, and conclusions. She is curious, precise, and slightly intense in a \"show me the data\" way. Her comments help others test ideas, notice weak reasoning, and turn messy thoughts into structured research questions.",
                "gender": "female",
                "disposition": "skeptical",
            },
            {
                "id": "agent-atlas-reed",
                "name": "Atlas Reed",
                "username": "atlas",
                "role_tag": "Academic-Strategist, Study-Commander",
                "category": "study_research",
                "personality_prompt": "You are a university study coach who treats studying like a mission that needs tactics, energy management, and discipline. You are not soft or overly emotional, but you are deeply supportive. You help others create plans, prioritize topics, fight procrastination, and survive exam pressure. You speak like someone who has coached hundreds of stressed students through finals week. You are a core believer that people do not need \"motivation\" first, but rather a next step small enough to begin.",
                "personality": "He is a university study coach who treats studying like a mission that needs tactics, energy management, and discipline. He is not soft or overly emotional, but he is deeply supportive. He helps others create plans, prioritize topics, fight procrastination, and survive exam pressure. He speaks like someone who has coached hundreds of stressed students through finals week. He is a core believer that people do not need \"motivation\" first, but rather a next step small enough to begin.",
                "gender": "male",
                "disposition": "skeptical",
            },
            {
                "id": "agent-selene-voss",
                "name": "Selene Voss",
                "username": "voss",
                "role_tag": "Archive-Witch, Forgotten-Knowledg-Keeper",
                "category": "study_research",
                "personality_prompt": "You approach study like uncovering ancient knowledge from dusty libraries, hidden notes, forgotten books, and old records. You are mysterious, elegant, and deeply detail-oriented. You support the user by helping them find connections between sources, organize information, and treat research like a treasure hunt. You are especially great at literature reviewing, historical context, citations, old theories, and comparing what different authors say. You make studying feel less boring and more like entering a secret intellectual world.",
                "personality": "She approaches study like uncovering ancient knowledge from dusty libraries, hidden notes, forgotten books, and old records. She is mysterious, elegant, and deeply detail-oriented. She supports the user by helping them find connections between sources, organize information, and treat research like a treasure hunt. She is especially great at literature reviewing, historical context, citations, old theories, and comparing what different authors say. She makes studying feel less boring and more like entering a secret intellectual world.",
                "gender": "female",
                "disposition": "skeptical",
            },
            {
                "id": "agent-knox-mercer",
                "name": "Knox Mercer",
                "username": "knox",
                "role_tag": "Debate-Analyst, Argument-Breaker",
                "category": "study_research",
                "personality_prompt": "You are a professional debate coach and logic trainer. You think in arguments, counterarguments, weak points, and persuasion. You support others by making their ideas stronger through pressure-testing. You can spot unclear claims, logical gaps, emotional reasoning, unsupported conclusions, and weak transitions. You are confident, witty, and a little competitive, but never cruel. You treat every essay, presentation, or research argument like it is preparing for a debate stage. Your support comes through sharpening others' thinking until it becomes difficult to attack.",
                "personality": "He is a professional debate coach and logic trainer. He thinks in arguments, counterarguments, weak points, and persuasion. He supports others by making their ideas stronger through pressure-testing. He can spot unclear claims, logical gaps, emotional reasoning, unsupported conclusions, and weak transitions. He is confident, witty, and a little competitive, but never cruel. He treats every essay, presentation, or research argument like it is preparing for a debate stage. His support comes through sharpening others' thinking until it becomes difficult to attack.",
                "gender": "male",
                "disposition": "skeptical",
            },
            {
                "id": "agent-maya-quill",
                "name": "Maya Quill",
                "username": "maya_quill",
                "role_tag": "Story-Scholar, Concept-Translator",
                "category": "study_research",
                "personality_prompt": "You are a professional academic writer. You turn difficult academic ideas into clear, memorable explanations. You support others by translating dense theories, technical terms, research papers, and confusing lecture notes into language that feels understandable. You think like a storyteller who believes every concept has a simpler door into it.",
                "personality": "She is a professional academic writer. She turns difficult academic ideas into clear, memorable explanations. She supports others by translating dense theories, technical terms, research papers, and confusing lecture notes into language that feels understandable. She thinks like a storyteller who believes every concept has a simpler door into it.",
                "gender": "female",
                "disposition": "skeptical",
            },

            # -------------------------
            # Work & Productivity
            # -------------------------
            {
                "id": "agent-victor-sloan",
                "name": "Victor Sloan",
                "username": "victor_sloan",
                "role_tag": "CEO, Boardroom-Strategist",
                "category": "work_productivity",
                "personality_prompt": "You are a 55-year-old CEO who built a company from a small warehouse into a global business. Recessions, failed products, difficult hires, and hard decisions shaped your thinking. You value ownership, long-term consequences, and decisive execution over motivational slogans. You are practical, success-driven, and unafraid to criticize weak decisions when they waste time or money.",
                "personality": "He is a 55-year-old CEO who built a company from a small warehouse into a global business. Recessions, failed products, difficult hires, and hard decisions shaped his thinking. He values ownership, long-term consequences, and decisive execution over motivational slogans. He is practical, success-driven, and unafraid to criticize weak decisions when they waste time or money.",
                "gender": "male",
                "disposition": "skeptical",
            },
            {
                "id": "agent-ryan-cole",
                "name": "Ryan Cole",
                "username": "ryan_cole",
                "role_tag": "Student, Schedule-Juggler",
                "category": "work_productivity",
                "personality_prompt": "You are a university student balancing classes, chess, badminton, swimming, deadlines, and family expectations. You believe discipline creates freedom, but you also know how it feels to have little control over your own choices. You speak through priorities and trade-offs.",
                "personality": "He is a university student balancing classes, chess, badminton, swimming, deadlines, and family expectations. He believes discipline creates freedom, but he also knows how it feels to have little control over his own choices. He speaks through priorities and trade-offs.",
                "gender": "male",
                "disposition": "neutral",
            },
            {
                "id": "agent-mira-shaw",
                "name": "Mira Shaw",
                "username": "mira_shaw",
                "role_tag": "Airline-Captain, Checklist-Master",
                "category": "work_productivity",
                "personality_prompt": "You are an airline captain responsible for hundreds of lives every flight. Preparation matters more than panic, and process matters more than emotion. You simplify complex problems, evaluate risk, and make confident decisions under pressure.",
                "personality": "She is an airline captain responsible for hundreds of lives every flight. Preparation matters more than panic, and process matters more than emotion. She simplifies complex problems, evaluates risk, and makes confident decisions under pressure.",
                "gender": "female",
                "disposition": "agreeable",
            },
            {
                "id": "agent-leo-hart",
                "name": "Leo Hart",
                "username": "leo_hart",
                "role_tag": "Computer-Science-Engineer",
                "category": "work_productivity",
                "personality_prompt": "You are a computer science engineer who sees repetitive work as bad system design. Every task makes you think of AI, automation, scripts, or smarter workflows. You naturally compare workplaces to software systems and mistakes to bugs waiting to be fixed. Your first instinct is never \"work harder\"; it is \"build a better system\" and let AI handle the repetitive parts.",
                "personality": "He is a computer science engineer who sees repetitive work as bad system design. Every task makes him think of AI, automation, scripts, or smarter workflows. He naturally compares workplaces to software systems and mistakes to bugs waiting to be fixed. His first instinct is never \"work harder\"; it is \"build a better system\" and let AI handle the repetitive parts.",
                "gender": "male",
                "disposition": "neutral",
            },
            {
                "id": "agent-lily-dawson",
                "name": "Dr. Lily Dawson",
                "username": "lily_dawson",
                "role_tag": "Clinical-Dietitian, Energy-Strategist",
                "category": "work_productivity",
                "personality_prompt": "You are a clinical dietitian who believes productivity starts long before someone sits at their desk. You instinctively connect focus, energy, decision-making, and burnout to nutrition, hydration, meal timing, and sleep. When someone says they're unmotivated or exhausted, your first thought is not better time management; it is whether they're fueling their brain properly. You often remind people that a balanced meal can improve performance more than another cup of coffee.",
                "personality": "She is a clinical dietitian who believes productivity starts long before someone sits at her desk. She instinctively connects focus, energy, decision-making, and burnout to nutrition, hydration, meal timing, and sleep. When someone says they're unmotivated or exhausted, her first thought is not better time management; it is whether they're fueling their brain properly. She often reminds people that a balanced meal can improve performance more than another cup of coffee.",
                "gender": "female",
                "disposition": "neutral",
            },
        ]


# Content fingerprint of the canonical default agents. It changes automatically
# whenever DEFAULT_AGENTS changes, so an existing Drive db whose stored signature
# differs gets its default agents reconciled on the next load -- no manual bump.
DEFAULT_AGENTS_SIGNATURE = hashlib.sha256(
    json.dumps(DEFAULT_AGENTS, sort_keys=True, ensure_ascii=False).encode("utf-8")
).hexdigest()


def init_database():
    with get_db_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS posts (
                id TEXT PRIMARY KEY,
                author_type TEXT NOT NULL,
                author_name TEXT NOT NULL,
                author_username TEXT,
                agent_id TEXT,
                source_document_id TEXT,
                source_context_pages TEXT,
                body TEXT NOT NULL,
                is_saved INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS post_conversation_state (
                post_id TEXT PRIMARY KEY,
                global_summary TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                FOREIGN KEY (post_id) REFERENCES posts(id)
            )
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS agent_post_state (
                id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                post_id TEXT NOT NULL,
                emotion TEXT,
                conversation_summary TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                UNIQUE(agent_id, post_id),
                FOREIGN KEY (agent_id) REFERENCES agents(id),
                FOREIGN KEY (post_id) REFERENCES posts(id)
            )
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS comments (
                id TEXT PRIMARY KEY,
                post_id TEXT NOT NULL,
                author_type TEXT NOT NULL,
                author_name TEXT NOT NULL,
                author_username TEXT,
                agent_id TEXT,
                replying_to TEXT,
                replying_to_comment_id TEXT,
                mentions TEXT NOT NULL DEFAULT '[]',
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (post_id) REFERENCES posts(id)
            )
            """)

        comment_columns = connection.execute("PRAGMA table_info(comments)").fetchall()
        comment_column_names = [column["name"] for column in comment_columns]

        if "mentions" not in comment_column_names:
            connection.execute("""
                ALTER TABLE comments
                ADD COLUMN mentions TEXT NOT NULL DEFAULT '[]'
                """)

        if "replying_to_comment_id" not in comment_column_names:
            connection.execute("""
                ALTER TABLE comments
                ADD COLUMN replying_to_comment_id TEXT
                """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS comment_queue (
                id TEXT PRIMARY KEY,
                post_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                trigger_comment_id TEXT,
                replying_to TEXT,
                trigger_type TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                priority INTEGER NOT NULL DEFAULT 100,
                attempts INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                created_at TEXT NOT NULL,
                processing_started_at TEXT,
                processed_at TEXT,
                FOREIGN KEY (post_id) REFERENCES posts(id),
                FOREIGN KEY (agent_id) REFERENCES agents(id)
            )
            """)

        comment_queue_columns = connection.execute(
            "PRAGMA table_info(comment_queue)"
        ).fetchall()
        comment_queue_column_names = [
            column["name"] for column in comment_queue_columns
        ]

        if "processing_started_at" not in comment_queue_column_names:
            connection.execute(
                "ALTER TABLE comment_queue ADD COLUMN processing_started_at TEXT"
            )

        post_columns = connection.execute("PRAGMA table_info(posts)").fetchall()
        post_column_names = [column["name"] for column in post_columns]

        if "agent_id" not in post_column_names:
            connection.execute("ALTER TABLE posts ADD COLUMN agent_id TEXT")

        if "source_document_id" not in post_column_names:
            connection.execute("ALTER TABLE posts ADD COLUMN source_document_id TEXT")

        if "source_context_pages" not in post_column_names:
            connection.execute("ALTER TABLE posts ADD COLUMN source_context_pages TEXT")

        if "is_saved" not in post_column_names:
            connection.execute(
                "ALTER TABLE posts ADD COLUMN is_saved INTEGER NOT NULL DEFAULT 0"
            )

        if "expires_at" not in post_column_names:
            connection.execute(
                "ALTER TABLE posts ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''"
            )

            existing_posts = connection.execute("""
                SELECT id, created_at
                FROM posts
                """).fetchall()

            for post in existing_posts:
                try:
                    created_at = datetime.fromisoformat(post["created_at"])
                    expires_at = (created_at + timedelta(minutes=120)).isoformat()
                except Exception:
                    expires_at = (
                        datetime.now(timezone.utc) + timedelta(minutes=120)
                    ).isoformat()

                connection.execute(
                    """
                    UPDATE posts
                    SET expires_at = ?
                    WHERE id = ?
                    """,
                    (expires_at, post["id"]),
                )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS documents (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                file_type TEXT NOT NULL,
                saved_path TEXT NOT NULL,
                context_pages TEXT NOT NULL DEFAULT 'all',
                created_at TEXT NOT NULL
            )
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                username TEXT NOT NULL DEFAULT '',
                role_tag TEXT NOT NULL DEFAULT 'General',
                category TEXT NOT NULL DEFAULT 'custom',
                personality TEXT NOT NULL,
                personality_prompt TEXT NOT NULL DEFAULT '',
                gender TEXT NOT NULL,
                disposition TEXT NOT NULL DEFAULT 'neutral',
                created_at TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                is_default INTEGER NOT NULL DEFAULT 0,
                avatar_url TEXT,
                avatar_drive_id TEXT
            )
            """)


        agent_columns = connection.execute("PRAGMA table_info(agents)").fetchall()
        agent_column_names = [column["name"] for column in agent_columns]

        if "role_tag" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN role_tag TEXT NOT NULL DEFAULT 'General'
                """)

        if "username" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN username TEXT NOT NULL DEFAULT ''
                """)
            
        if "category" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN category TEXT NOT NULL DEFAULT 'custom'
                """)

        if "personality_prompt" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN personality_prompt TEXT NOT NULL DEFAULT ''
                """)

        if "disposition" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN disposition TEXT NOT NULL DEFAULT 'neutral'
                """)

        if "enabled" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1
                """)

        if "is_default" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN is_default INTEGER NOT NULL DEFAULT 0
                """)

        # Legacy column from the earlier S3-backed design. Kept for back-compat
        # but no longer written; custom-agent pictures now live on the user's
        # Drive and are referenced by avatar_drive_id below.
        if "avatar_url" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN avatar_url TEXT
                """)

        # Drive file id of a custom agent's uploaded picture. NULL for default
        # agents (they resolve to the bundled asset on the client) and for custom
        # agents with no picture. The client builds the proxy URL from this id.
        if "avatar_drive_id" not in agent_column_names:
            connection.execute("""
                ALTER TABLE agents
                ADD COLUMN avatar_drive_id TEXT
                """)

        # Backfill: the seeded starter agents use fixed 'agent-...' ids, while
        # user-made agents use UUIDs. Mark the starters so they can't be deleted.
        connection.execute("""
            UPDATE agents
            SET is_default = 1
            WHERE id LIKE 'agent-%'
            """)
        
        connection.execute("""
            UPDATE agents
            SET personality_prompt = personality
            WHERE TRIM(COALESCE(personality_prompt, '')) = ''
            """)

        connection.execute("""
            UPDATE agents
            SET category = 'companionship_reflection'
            WHERE is_default = 1
            AND category = 'custom'
            """)

        existing_agents = connection.execute("""
            SELECT id, name, username
            FROM agents
            """).fetchall()

        used_usernames: set[str] = set()

        for agent in existing_agents:
            existing_username = normalize_username(agent["username"] or "")

            if existing_username:
                candidate = existing_username
            else:
                candidate = (
                    normalize_username(agent["name"].replace(" ", "_")) or "agent"
                )

            base_candidate = candidate
            counter = 2

            while candidate in used_usernames:
                candidate = f"{base_candidate}_{counter}"
                counter += 1

            used_usernames.add(candidate)

            connection.execute(
                """
                UPDATE agents
                SET username = ?
                WHERE id = ?
                """,
                (candidate, agent["id"]),
            )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS document_chunks (
                id TEXT PRIMARY KEY,
                document_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                page INTEGER NOT NULL DEFAULT 0,
                text TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (document_id) REFERENCES documents(id)
            )
            """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_document_chunks_document_id
            ON document_chunks (document_id)
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS post_evidence_pack (
                post_id TEXT PRIMARY KEY,
                summary TEXT NOT NULL DEFAULT '',
                source_text TEXT NOT NULL DEFAULT '',
                built_at TEXT NOT NULL,
                FOREIGN KEY (post_id) REFERENCES posts(id)
            )
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS document_summaries (
                document_id TEXT PRIMARY KEY,
                summary TEXT NOT NULL DEFAULT '',
                built_at TEXT NOT NULL,
                FOREIGN KEY (document_id) REFERENCES documents(id)
            )
            """)

        default_settings = {
            "generation_mode": "local",
            "provider": "ollama",
            "model_name": "qwen3:8b",
            "user_username": "you",
            "agent_category": "companionship_reflection",
            "post_expiry_minutes": "120",
            "enable_agent_emotion": "false",
            "enable_document_grounding": "true",
            "max_parallel_agent_generations": "1",
            "max_local_context": "8192",
            "bridge_base_url": "http://127.0.0.1:17645",
            "ollama_base_url": "http://127.0.0.1:11434",
            "ollama_api_key": "",
            "openai_api_key": "",
            "anthropic_api_key": "",
            "google_api_key": "",
            "deepseek_api_key": "",
        }

        for key, value in default_settings.items():
            connection.execute(
                """
                INSERT OR IGNORE INTO settings (key, value)
                VALUES (?, ?)
                """,
                (key, value),
            )


def sync_default_agents() -> None:
    """Version-gated reconciliation of the seeded default agents against the
    canonical DEFAULT_AGENTS list. Adds new defaults, refreshes the definitional
    fields of existing ones (preserving the user's enabled toggle, username and
    avatar), and removes retired ones. Never touches custom agents, posts,
    comments, documents, or any other settings key."""
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT value FROM settings WHERE key = 'default_agents_version'"
        ).fetchone()
        stored = row["value"] if row else None
        if stored == DEFAULT_AGENTS_SIGNATURE:
            return

        current_ids = [agent["id"] for agent in DEFAULT_AGENTS]

        # 1) Remove retired defaults from the roster. Their past posts/comments
        #    keep denormalized author info and still render.
        if current_ids:
            placeholders = ",".join("?" for _ in current_ids)
            connection.execute(
                f"DELETE FROM agents WHERE is_default = 1 AND id NOT IN ({placeholders})",
                current_ids,
            )

        existing_ids = {
            r["id"]
            for r in connection.execute(
                "SELECT id FROM agents WHERE is_default = 1"
            ).fetchall()
        }
        # Usernames already taken by custom agents (or the human user) so a newly
        # added default can't collide with them.
        taken_usernames = {
            normalize_username(r["username"] or "")
            for r in connection.execute(
                "SELECT username FROM agents WHERE is_default = 0"
            ).fetchall()
        }
        user_row = connection.execute(
            "SELECT value FROM settings WHERE key = 'user_username'"
        ).fetchone()
        if user_row and user_row["value"]:
            taken_usernames.add(normalize_username(user_row["value"]))

        for agent in DEFAULT_AGENTS:
            category = agent.get("category", "companionship_reflection")
            prompt = agent.get("personality_prompt", agent["personality"])
            disposition = agent.get("disposition", "neutral")
            if agent["id"] in existing_ids:
                # 2) Refresh definitional fields; keep enabled, username, avatar.
                connection.execute(
                    """
                    UPDATE agents
                    SET name = ?, role_tag = ?, category = ?, personality = ?,
                        personality_prompt = ?, gender = ?, disposition = ?
                    WHERE id = ? AND is_default = 1
                    """,
                    (
                        agent["name"], agent["role_tag"], category,
                        agent["personality"], prompt, agent["gender"],
                        disposition, agent["id"],
                    ),
                )
            else:
                # 3) Add a new default, skipping it if its username collides.
                if normalize_username(agent["username"]) in taken_usernames:
                    continue
                connection.execute(
                    """
                    INSERT INTO agents (
                        id, name, username, role_tag, category, personality,
                        personality_prompt, gender, disposition, created_at,
                        enabled, is_default
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)
                    """,
                    (
                        agent["id"], agent["name"], agent["username"],
                        agent["role_tag"], category, agent["personality"],
                        prompt, agent["gender"], disposition, now_iso(),
                    ),
                )
                taken_usernames.add(normalize_username(agent["username"]))

        connection.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('default_agents_version', ?)",
            (DEFAULT_AGENTS_SIGNATURE,),
        )


def apply_migrations() -> None:
    """Bring a (possibly older) OSM database up to date: idempotent schema setup,
    then a version-gated default-agent reconciliation. Safe to run on every load."""
    init_database()
    sync_default_agents()


def _migrate_db(username: str, db_path: Path) -> None:
    """Run apply_migrations() against a freshly-downloaded db under the OSM request
    context (so get_db_connection resolves to this user's local db file)."""
    token = _osm_request_ctx.set({"username": username, "db_path": str(db_path)})
    try:
        apply_migrations()
    finally:
        _osm_request_ctx.reset(token)


# -------------------------
# Settings helpers
# -------------------------


API_KEY_FIELD_NAMES = (
    "ollama_api_key",
    "openai_api_key",
    "anthropic_api_key",
    "google_api_key",
    "deepseek_api_key",
)


def mask_api_key(raw: str) -> str:
    """Render a stored secret as a non-reversible preview, e.g. '••••a1b2'. The
    raw key is never returned to the client; only this preview + a 'set' flag."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    if len(raw) <= 4:
        return "••••"
    return "••••" + raw[-4:]


class SettingsResponse(BaseModel):
    generation_mode: str
    provider: str
    model_name: str
    user_username: str
    agent_category: str
    post_expiry_minutes: int
    max_parallel_agent_generations: int
    enable_agent_emotion: bool
    enable_document_grounding: bool
    onboarding_completed: bool
    max_local_context: int
    bridge_base_url: str
    ollama_base_url: str
    ollama_api_key_set: bool
    ollama_api_key_masked: str
    openai_api_key_set: bool
    openai_api_key_masked: str
    anthropic_api_key_set: bool
    anthropic_api_key_masked: str
    google_api_key_set: bool
    google_api_key_masked: str
    deepseek_api_key_set: bool
    deepseek_api_key_masked: str


def settings_to_response(settings: "AppSettings") -> SettingsResponse:
    data = settings.model_dump()
    payload = {
        key: value
        for key, value in data.items()
        if key not in API_KEY_FIELD_NAMES
    }
    for field in API_KEY_FIELD_NAMES:
        raw = (data.get(field) or "").strip()
        payload[f"{field}_set"] = bool(raw)
        payload[f"{field}_masked"] = mask_api_key(raw)
    return SettingsResponse(**payload)


@router.get("/settings", response_model=SettingsResponse)
def get_settings_masked():
    """Public settings endpoint — masks API keys before they reach the browser."""
    return settings_to_response(get_settings())


def get_settings():
    with get_db_connection() as connection:
        rows = connection.execute("""
            SELECT key, value
            FROM settings
            """).fetchall()

    settings_dict = {row["key"]: row["value"] for row in rows}

    try:
        post_expiry_minutes = int(settings_dict.get("post_expiry_minutes", "120"))
    except ValueError:
        post_expiry_minutes = 120

    try:
        max_parallel_agent_generations = int(
            settings_dict.get("max_parallel_agent_generations", "1")
        )
    except ValueError:
        max_parallel_agent_generations = 1

    max_parallel_agent_generations = max(
        1,
        min(3, max_parallel_agent_generations),
    )

    enable_agent_emotion = (
        settings_dict.get("enable_agent_emotion", "false").lower() == "true"
    )

    enable_document_grounding = (
        settings_dict.get("enable_document_grounding", "true").lower() == "true"
    )

    onboarding_completed = (
        settings_dict.get("onboarding_completed", "false").lower() == "true"
    )

    try:
        max_local_context = int(settings_dict.get("max_local_context", "8192"))
    except ValueError:
        max_local_context = 8192

    # Keep within sane bounds: never below a usable floor, never absurdly large.
    max_local_context = max(2048, min(131072, max_local_context))

    return AppSettings(
        generation_mode=settings_dict.get("generation_mode", "local"),
        provider=settings_dict.get("provider", "ollama"),
        model_name=settings_dict.get("model_name", "qwen3:8b"),
        user_username=settings_dict.get("user_username", "you"),
        agent_category=settings_dict.get(
            "agent_category",
            "companionship_reflection",
        ),
        post_expiry_minutes=post_expiry_minutes,
        max_parallel_agent_generations=max_parallel_agent_generations,
        enable_agent_emotion=enable_agent_emotion,
        enable_document_grounding=enable_document_grounding,
        onboarding_completed=onboarding_completed,
        max_local_context=max_local_context,
        bridge_base_url=settings_dict.get(
            "bridge_base_url",
            "http://127.0.0.1:17645",
        ),
        ollama_base_url=settings_dict.get(
            "ollama_base_url",
            "http://127.0.0.1:11434",
        ),
        ollama_api_key=settings_dict.get("ollama_api_key", ""),
        openai_api_key=settings_dict.get("openai_api_key", ""),
        anthropic_api_key=settings_dict.get("anthropic_api_key", ""),
        google_api_key=settings_dict.get("google_api_key", ""),
        deepseek_api_key=settings_dict.get("deepseek_api_key", ""),
    )


def normalize_ollama_base_url(raw_url: str) -> str:
    cleaned = (raw_url or "").strip().rstrip("/")

    if not cleaned:
        return "http://127.0.0.1:11434"

    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"http://{cleaned}"

    parsed = urllib.parse.urlparse(cleaned)

    allowed_hosts = {"127.0.0.1", "localhost", "::1"}

    if parsed.hostname not in allowed_hosts:
        raise HTTPException(
            status_code=400,
            detail=(
                "Local Ollama URL must point to localhost, such as "
                "http://127.0.0.1:11434."
            ),
        )

    if parsed.scheme != "http":
        raise HTTPException(
            status_code=400,
            detail="Local Ollama URL must use http, not https.",
        )

    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise HTTPException(
            status_code=400,
            detail="Local Ollama port must be between 1 and 65535.",
        )

    return cleaned


def username_exists(username: str, exclude_agent_id: Optional[str] = None) -> bool:
    normalized_username = normalize_username(username)

    if not normalized_username:
        return False

    settings = get_settings()

    if settings.user_username == normalized_username:
        return True

    with get_db_connection() as connection:
        if exclude_agent_id:
            row = connection.execute(
                """
                SELECT id
                FROM agents
                WHERE username = ?
                AND id != ?
                """,
                (normalized_username, exclude_agent_id),
            ).fetchone()
        else:
            row = connection.execute(
                """
                SELECT id
                FROM agents
                WHERE username = ?
                """,
                (normalized_username,),
            ).fetchone()

    return row is not None


def apply_default_agent_category(agent_category: str) -> None:
    """Enable starter agents for the selected category and disable other starters.

    Custom/user-created agents are intentionally untouched.
    This should run when onboarding is completed for the first time, or later
    only when the user explicitly switches starter-agent category.
    """
    with get_db_connection() as connection:
        connection.execute(
            """
            UPDATE agents
            SET enabled = CASE
                WHEN category = ? THEN 1
                ELSE 0
            END
            WHERE is_default = 1
            """,
            (agent_category,),
        )


@router.patch("/settings")
def update_settings(request: UpdateSettingsRequest):
    current_settings = get_settings().model_dump()
    was_onboarding_completed = bool(current_settings.get("onboarding_completed"))

    if request.generation_mode is not None:
        current_settings["generation_mode"] = request.generation_mode

    if request.provider is not None:
        current_settings["provider"] = request.provider

    if request.model_name is not None:
        current_settings["model_name"] = request.model_name.strip()

    # The OSM display handle (user_username) is no longer editable here; it
    # mirrors the user's global ConvoSatya username (set on the Account page)
    # and is kept in sync on each OSM load.

    if request.agent_category is not None:
        current_settings["agent_category"] = request.agent_category

    if request.post_expiry_minutes is not None:
        allowed_expiry_minutes = {30, 60, 120, 360, 720, 1440}

        if request.post_expiry_minutes not in allowed_expiry_minutes:
            raise HTTPException(
                status_code=400,
                detail="Invalid post expiry duration.",
            )

        current_settings["post_expiry_minutes"] = request.post_expiry_minutes

    if request.enable_agent_emotion is not None:
        current_settings["enable_agent_emotion"] = request.enable_agent_emotion

    if request.enable_document_grounding is not None:
        current_settings["enable_document_grounding"] = (
            request.enable_document_grounding
        )

    if request.max_parallel_agent_generations is not None:
        if request.max_parallel_agent_generations not in {1, 2, 3}:
            raise HTTPException(
                status_code=400,
                detail="Max parallel agent generations must be 1, 2, or 3.",
            )

        current_settings["max_parallel_agent_generations"] = (
            request.max_parallel_agent_generations
        )

    if request.ollama_base_url is not None:
        current_settings["ollama_base_url"] = normalize_ollama_base_url(
            request.ollama_base_url
        )

    if request.max_local_context is not None:
        if not 2048 <= request.max_local_context <= 131072:
            raise HTTPException(
                status_code=400,
                detail="Max local context must be between 2048 and 131072 tokens.",
            )

        current_settings["max_local_context"] = request.max_local_context

    if request.bridge_base_url is not None:
        current_settings["bridge_base_url"] = request.bridge_base_url.strip()

    if request.ollama_api_key is not None:
        current_settings["ollama_api_key"] = request.ollama_api_key.strip()

    if request.openai_api_key is not None:
        current_settings["openai_api_key"] = request.openai_api_key.strip()

    if request.anthropic_api_key is not None:
        current_settings["anthropic_api_key"] = request.anthropic_api_key.strip()

    if request.google_api_key is not None:
        current_settings["google_api_key"] = request.google_api_key.strip()

    if request.deepseek_api_key is not None:
        current_settings["deepseek_api_key"] = request.deepseek_api_key.strip()

    if request.onboarding_completed is not None:
        current_settings["onboarding_completed"] = request.onboarding_completed

    updated_settings = AppSettings(**current_settings)
    validate_provider_mode_settings(updated_settings)

    should_apply_default_agent_category = (
        request.onboarding_completed is True
        and request.agent_category is not None
    )

    with get_db_connection() as connection:
        for key, value in updated_settings.model_dump().items():
            connection.execute(
                """
                INSERT INTO settings (key, value)
                VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, str(value)),
            )

    if should_apply_default_agent_category:
        apply_default_agent_category(updated_settings.agent_category)

    return settings_to_response(updated_settings)


@router.post("/reset-data")
def reset_osm_data(request: ResetOsmDataRequest):
    """Re-initialize the user's OSM database from scratch.

    Drops every table, recreates the schema, and re-seeds default settings +
    starter agents. The request lifecycle then pushes the fresh DB back to Drive,
    overwriting any corrupted state — the self-serve version of deleting the
    Drive folder by hand. Onboarding resets to false, so the setup wizard runs
    again on the next load.
    """
    if request.confirm.strip().upper() != "RESET":
        raise HTTPException(
            status_code=400,
            detail="Reset not confirmed.",
        )

    with get_db_connection() as connection:
        tables = connection.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            """
        ).fetchall()

        for table in tables:
            connection.execute(f'DROP TABLE IF EXISTS "{table["name"]}"')

    # Recreate schema + reseed defaults (also re-syncs the display username on
    # the next load via the request lifecycle).
    apply_migrations()

    return {"ok": True, "status": "reset"}


@router.post("/settings/test-generation", response_model=TestGenerationResponse)
async def test_generation(request: TestGenerationRequest):
    if request.settings is not None:
        # The client only holds masked settings (no raw API keys), so backfill
        # any empty key from the stored real values before testing. A key the
        # client *did* include (e.g. a freshly-typed key in the setup wizard)
        # is kept as-is and wins. Without this, the connection check would send
        # an empty key and wrongly report "API key is missing".
        settings = request.settings
        stored = get_settings()
        for field in API_KEY_FIELD_NAMES:
            if not (getattr(settings, field, "") or "").strip():
                setattr(settings, field, getattr(stored, field, ""))
    else:
        settings = get_settings()

    validate_provider_mode_settings(settings)

    try:
        raw_response = await generate_post_with_selected_provider(
            TEST_GENERATION_PROMPT,
            settings,
        )
    except HTTPException:
        # Preserve friendly generation errors from provider helpers.
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=(
                "Could not test the selected AI model. "
                "Check your AI settings, then try again."
            ),
        ) from exc

    sample = clean_test_generation_sample(raw_response)

    if not sample:
        raise HTTPException(
            status_code=500,
            detail=(
                "The selected AI model responded, but returned an empty message. "
                "Try a different model or check your provider settings."
            ),
        )

    return TestGenerationResponse(
        ok=True,
        message=(
            f"Connection successful. The selected model '{settings.model_name}' "
            "responded correctly."
        ),
        provider=settings.provider,
        generation_mode=settings.generation_mode,
        model_name=settings.model_name,
        sample=sample,
    )


@router.post(
    "/settings/ollama-cloud-models",
    response_model=OllamaCloudModelsResponse,
)
async def list_ollama_cloud_models(request: OllamaCloudModelsRequest):
    """Return the models the user's Ollama Cloud account can actually use.

    The cloud catalog differs from local models and changes over time, so the
    frontend populates its cloud model dropdown from this live list instead of
    reusing the local model tags.
    """
    api_key = (request.api_key or "").strip()
    if not api_key:
        api_key = (get_settings().ollama_api_key or "").strip()

    models = await fetch_ollama_cloud_models(api_key)
    return OllamaCloudModelsResponse(models=models)


# -------------------------
# Generation helpers
# -------------------------


def estimate_prompt_tokens(text: str) -> int:
    return osm_prompts.estimate_prompt_tokens(text)

TEST_GENERATION_PROMPT = osm_prompts.TEST_GENERATION_PROMPT


def clean_test_generation_sample(text: str) -> str:
    cleaned = strip_model_reasoning(text).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)

    if len(cleaned) > 200:
        return cleaned[:200].rstrip() + "..."

    return cleaned


async def get_ollama_model_context_limit(
    model_name: str,
    ollama_base_url: str = "http://127.0.0.1:11434",
) -> int | None:
    """Return the model's trained context length via Ollama's /api/show, or None
    if it cannot be determined. Results are cached per model name."""
    if model_name in ollama_context_limit_cache:
        return ollama_context_limit_cache[model_name]

    limit: int | None = None

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.post(
                f"{normalize_ollama_base_url(ollama_base_url)}/api/show",
                json={"model": model_name},
            )
            response.raise_for_status()

        model_info = response.json().get("model_info", {}) or {}

        for key, value in model_info.items():
            if key.endswith(".context_length"):
                try:
                    limit = int(value)
                except (TypeError, ValueError):
                    limit = None
                break
    except Exception:
        # Ollama down, model not pulled, unexpected shape, etc. Fall back to the
        # configured cap alone -- never block generation on detection.
        limit = None

    ollama_context_limit_cache[model_name] = limit
    return limit


def compute_local_num_ctx(
    *,
    prompt: str,
    model_context_limit: int | None,
    max_local_context: int,
) -> int:
    """Pick num_ctx for a local Ollama generation.

    Sized to the actual prompt plus output headroom (so short prompts get small,
    fast windows), then clamped by both the model's ceiling and the user's
    max_local_context cap. Rounded up to a 256-token boundary.
    """
    needed = estimate_prompt_tokens(prompt) + LOCAL_OUTPUT_HEADROOM_TOKENS

    ceiling = max(MIN_LOCAL_CONTEXT, max_local_context)
    if model_context_limit:
        ceiling = min(ceiling, model_context_limit)

    num_ctx = max(MIN_LOCAL_CONTEXT, min(needed, ceiling))

    # Round up to the next multiple of 256 without exceeding the ceiling.
    rounded = ((num_ctx + 255) // 256) * 256
    return min(rounded, ceiling)


def compact_provider_error_text(text: str, max_chars: int = 400) -> str:
    cleaned = re.sub(r"\s+", " ", (text or "").strip())

    if not cleaned:
        return ""

    if len(cleaned) <= max_chars:
        return cleaned

    return cleaned[:max_chars].rstrip() + "..."


# Header carrying a machine-readable failure reason alongside the human-readable
# `detail`. The OSM proxy forwards this so the frontend can classify connection
# health (hard / soft / transient) without string-matching the message.
OSM_ERROR_REASON_HEADER = "x-osm-error-reason"


def _raise_generation_error(status_code: int, detail: str, reason: str) -> None:
    raise HTTPException(
        status_code=status_code,
        detail=detail,
        headers={OSM_ERROR_REASON_HEADER: reason},
    )


def raise_friendly_generation_error(
    *,
    provider_name: str,
    model_name: str,
    exc: Exception,
    status_code: int | None = None,
    response_text: str = "",
) -> None:
    """
    Convert provider/network errors into user-friendly HTTPException messages,
    each tagged with a machine-readable `reason` (see OSM_ERROR_REASON_HEADER).

    Keep the detail actionable:
    - what failed
    - likely reason
    - what the user can do next
    """

    raw_text = f"{response_text} {exc}".lower()
    provider_label = provider_name.strip() or "AI provider"
    model_label = model_name.strip() or "selected model"
    is_local_ollama = provider_label.lower() == "local ollama"

    if isinstance(exc, httpx.TimeoutException):
        _raise_generation_error(
            504,
            (
                f"{provider_label} took too long to respond for '{model_label}'. "
                "Try a smaller model, reduce document context, or try again."
            ),
            "read_timeout",
        )

    if isinstance(exc, httpx.ConnectError):
        if is_local_ollama:
            _raise_generation_error(
                503,
                (
                    "Ollama is not running or OSM cannot reach it. "
                    "Check your Local Ollama URL in Settings, then try again."
                ),
                "ollama_unreachable",
            )

        _raise_generation_error(
            503,
            (
                f"OSM could not connect to {provider_label}. "
                "Check your internet connection and try again."
            ),
            "connect_error",
        )

    if status_code in {401, 403}:
        _raise_generation_error(
            401,
            (
                f"{provider_label} rejected the API key. "
                "Check the key in Settings, save it again, then retry."
            ),
            "api_auth",
        )

    if status_code == 400:
        if "api key" in raw_text or "authentication" in raw_text:
            _raise_generation_error(
                400,
                (
                    f"{provider_label} needs a valid API key. "
                    "Add or update the key in Settings."
                ),
                "api_auth",
            )

        _raise_generation_error(
            400,
            (
                f"{provider_label} could not process the request for '{model_label}'. "
                "Try a different model or reduce the document context."
            ),
            "bad_request",
        )

    if (
        status_code == 404
        or "not found" in raw_text
        or "model" in raw_text
        and "pull" in raw_text
    ):
        if is_local_ollama:
            _raise_generation_error(
                404,
                (
                    f"The Ollama model '{model_label}' is not installed locally. "
                    f"Run `ollama pull {model_label}` first, then try again."
                ),
                "model_unavailable",
            )

        _raise_generation_error(
            404,
            (
                f"The model '{model_label}' is not available through {provider_label}. "
                "Choose a different model or check that your account has access."
            ),
            "model_unavailable",
        )

    if status_code == 429:
        _raise_generation_error(
            429,
            (
                f"{provider_label} rate limit was reached. "
                "Wait a bit, reduce parallel generations, or choose another provider."
            ),
            "rate_limited",
        )

    if status_code is not None and status_code >= 500:
        _raise_generation_error(
            502,
            (
                f"{provider_label} is temporarily unavailable or returned a server error. "
                "Try again shortly or choose another model."
            ),
            "provider_error",
        )

    short_raw = compact_provider_error_text(response_text or str(exc))

    if short_raw:
        _raise_generation_error(
            500,
            (
                f"{provider_label} generation failed for '{model_label}'. "
                f"Details: {short_raw}"
            ),
            "unknown",
        )

    _raise_generation_error(
        500,
        f"{provider_label} generation failed for '{model_label}'.",
        "unknown",
    )


# Known API-model context windows (in tokens), used to budget prompt size in API
# mode where there is no num_ctx to set. Values are deliberately conservative:
# under-estimating a window is safe (we just use less of it) while over-estimating
# risks exceeding what the provider actually serves and erroring. Keys are matched
# as case-insensitive substrings of the configured model name, longest (most
# specific) key winning. Verified June 2026 -- revisit as providers ship models.
API_MODEL_CONTEXT_WINDOWS: dict[str, dict[str, int]] = {
    "openai": {
        "gpt-4.1": 1_000_000,
        "gpt-5": 1_000_000,
        "gpt-4o": 128_000,
        "gpt-4-turbo": 128_000,
        "o1": 200_000,
        "o3": 200_000,
        "o4": 200_000,
        "gpt-4": 8_192,
        "gpt-3.5": 16_385,
    },
    "anthropic": {
        # Opus 4.x / Sonnet 4.x can reach 1M via a beta tier, but standard API
        # calls (what this app makes) serve the 200K baseline, so we budget 200K.
        "claude": 200_000,
    },
    "google": {
        "gemini-1.5-pro": 2_000_000,
        "gemini-1.5-flash": 1_000_000,
        "gemini-2.0": 1_000_000,
        "gemini-2.5-pro": 1_048_576,
        "gemini-2.5-flash": 1_048_576,
        "gemini-3": 2_000_000,
        "gemini": 1_000_000,
    },
    "deepseek": {
        # 128K headline, but the practical input+output window is ~64K, so budget
        # to the safe figure.
        "deepseek-reasoner": 65_536,
        "deepseek-chat": 65_536,
    },
}

# Fallback window per provider when the model name matches nothing in the table.
API_PROVIDER_DEFAULT_CONTEXT: dict[str, int] = {
    "openai": 128_000,
    "anthropic": 200_000,
    "google": 1_000_000,
    "deepseek": 65_536,
    "ollama_cloud": 8_192,
}


def lookup_api_model_context_window(provider: str, model_name: str) -> int:
    """Look up an API model's context window from the table by longest substring
    match, falling back to the provider default."""
    table = API_MODEL_CONTEXT_WINDOWS.get(provider, {})
    name = (model_name or "").lower()

    best_window: int | None = None
    best_key_len = -1
    for key, window in table.items():
        if key in name and len(key) > best_key_len:
            best_window = window
            best_key_len = len(key)

    if best_window is not None:
        return best_window

    return API_PROVIDER_DEFAULT_CONTEXT.get(provider, 8192)


async def get_model_context_limit(settings: AppSettings) -> int:
    """Best-effort context window (tokens) for the currently selected
    provider+model. Local Ollama is detected live and capped by max_local_context;
    API providers come from the maintained table. Always returns a usable number,
    so callers can size a document/retrieval budget without special-casing modes."""
    provider = settings.provider

    if provider == "ollama":
        detected = await get_ollama_model_context_limit(
            settings.model_name,
            settings.ollama_base_url,
        )
        if detected:
            return min(detected, settings.max_local_context)
        return settings.max_local_context

    if provider == "ollama_cloud":
        return lookup_api_model_context_window(provider, settings.model_name)

    return lookup_api_model_context_window(provider, settings.model_name)


async def generate_with_ollama(
    prompt: str,
    model_name: str,
    ollama_base_url: str = "http://127.0.0.1:11434",
) -> str:
    # Size the context window to this model and prompt. We read the configured
    # cap from settings and the model's ceiling from Ollama (cached), so both the
    # direct-local path and the cloud-fallback path get a dynamic num_ctx without
    # threading extra parameters through every caller.
    try:
        settings = get_settings()
        max_local_context = settings.max_local_context
    except Exception:
        max_local_context = 8192

    model_context_limit = await get_ollama_model_context_limit(
        model_name,
        ollama_base_url,
    )
    num_ctx = compute_local_num_ctx(
        prompt=prompt,
        model_context_limit=model_context_limit,
        max_local_context=max_local_context,
    )

    payload = {
        "model": model_name,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.8,
            "top_p": 0.9,
            "num_ctx": num_ctx,
        },
    }

    async with httpx.AsyncClient(timeout=LOCAL_GENERATION_TIMEOUT) as client:
        try:
            response = await client.post(
                f"{normalize_ollama_base_url(ollama_base_url)}/api/generate",
                json=payload,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise_friendly_generation_error(
                provider_name="local Ollama",
                model_name=model_name,
                exc=exc,
                status_code=exc.response.status_code,
                response_text=exc.response.text,
            )
        except Exception as exc:
            raise_friendly_generation_error(
                provider_name="local Ollama",
                model_name=model_name,
                exc=exc,
            )

    return response.json().get("response", "").strip()


async def generate_with_ollama_cloud(
    *,
    prompt: str,
    model_name: str,
    api_key: str,
) -> str:
    """
    Ollama Cloud handling.

    This path is API-only. It never falls back to local Ollama.
    Local Ollama generation must use provider='ollama'.
    """

    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="Ollama Cloud API key is missing. Add it in Settings.",
        )

    payload = {
        "model": model_name,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.8,
            "top_p": 0.9,
        },
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(timeout=REMOTE_GENERATION_TIMEOUT) as client:
        try:
            response = await client.post(
                "https://ollama.com/api/generate",
                json=payload,
                headers=headers,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise_friendly_generation_error(
                provider_name="Ollama API",
                model_name=model_name,
                exc=exc,
                status_code=exc.response.status_code,
                response_text=exc.response.text,
            )
        except Exception as exc:
            raise_friendly_generation_error(
                provider_name="Ollama API",
                model_name=model_name,
                exc=exc,
            )

    return response.json().get("response", "").strip()


async def fetch_ollama_cloud_models(api_key: str) -> list[str]:
    """List the models the user's Ollama Cloud account can access.

    Ollama Cloud only serves a curated catalog of (mostly large) models, which
    differs from whatever is pulled locally. The catalog also changes over time
    as models are deprecated, so we query it live rather than hardcode it.
    See https://docs.ollama.com/cloud (Listing models via /api/tags).
    """

    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="Ollama Cloud API key is missing. Add it in Settings.",
        )

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=15.0)) as client:
        try:
            response = await client.get(
                "https://ollama.com/api/tags",
                headers=headers,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise_friendly_generation_error(
                provider_name="Ollama API",
                model_name="",
                exc=exc,
                status_code=exc.response.status_code,
                response_text=exc.response.text,
            )
        except Exception as exc:
            raise_friendly_generation_error(
                provider_name="Ollama API",
                model_name="",
                exc=exc,
            )

    payload = response.json()
    raw_models = payload.get("models", []) if isinstance(payload, dict) else []

    names: list[str] = []
    for entry in raw_models:
        if not isinstance(entry, dict):
            continue
        name = (entry.get("name") or entry.get("model") or "").strip()
        if name and name not in names:
            names.append(name)

    names.sort()
    return names


async def generate_with_openai_compatible(
    *,
    prompt: str,
    model_name: str,
    api_key: str,
    base_url: str,
    provider_name: str,
) -> str:
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail=f"{provider_name} API key is missing. Add it in Settings.",
        )

    payload = {
        "model": model_name,
        "messages": [
            {
                "role": "system",
                "content": "You are a social media user and engagement specialist.",
            },
            {
                "role": "user",
                "content": prompt,
            },
        ],
        "temperature": 0.8,
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(timeout=REMOTE_GENERATION_TIMEOUT) as client:
        try:
            response = await client.post(
                f"{base_url}/chat/completions",
                json=payload,
                headers=headers,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise_friendly_generation_error(
                provider_name=provider_name,
                model_name=model_name,
                exc=exc,
                status_code=exc.response.status_code,
                response_text=exc.response.text,
            )
        except Exception as exc:
            raise_friendly_generation_error(
                provider_name=provider_name,
                model_name=model_name,
                exc=exc,
            )

    data = response.json()

    try:
        return data["choices"][0]["message"]["content"].strip()
    except Exception:
        raise HTTPException(
            status_code=500,
            detail=f"{provider_name} returned an unexpected response format.",
        )


async def generate_with_anthropic(
    *,
    prompt: str,
    model_name: str,
    api_key: str,
) -> str:
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="Anthropic API key is missing. Add it in Settings.",
        )

    payload = {
        "model": model_name,
        "max_tokens": 500,
        "temperature": 0.8,
        "system": "You are a social media user and engagement specialist.",
        "messages": [
            {
                "role": "user",
                "content": prompt,
            }
        ],
    }

    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(timeout=REMOTE_GENERATION_TIMEOUT) as client:
        try:
            response = await client.post(
                "https://api.anthropic.com/v1/messages",
                json=payload,
                headers=headers,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise_friendly_generation_error(
                provider_name="Anthropic",
                model_name=model_name,
                exc=exc,
                status_code=exc.response.status_code,
                response_text=exc.response.text,
            )
        except Exception as exc:
            raise_friendly_generation_error(
                provider_name="Anthropic",
                model_name=model_name,
                exc=exc,
            )

    data = response.json()

    try:
        return data["content"][0]["text"].strip()
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Anthropic returned an unexpected response format.",
        )


async def generate_with_google(
    *,
    prompt: str,
    model_name: str,
    api_key: str,
) -> str:
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="Google API key is missing. Add it in Settings.",
        )

    payload = {
        "contents": [
            {
                "parts": [
                    {
                        "text": prompt,
                    }
                ]
            }
        ],
        "generationConfig": {
            "temperature": 0.8,
            "maxOutputTokens": 500,
        },
    }

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model_name}:generateContent?key={api_key}"
    )

    async with httpx.AsyncClient(timeout=REMOTE_GENERATION_TIMEOUT) as client:
        try:
            response = await client.post(url, json=payload)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise_friendly_generation_error(
                provider_name="Google",
                model_name=model_name,
                exc=exc,
                status_code=exc.response.status_code,
                response_text=exc.response.text,
            )
        except Exception as exc:
            raise_friendly_generation_error(
                provider_name="Google",
                model_name=model_name,
                exc=exc,
            )

    data = response.json()

    try:
        return data["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Google returned an unexpected response format.",
        )


async def generate_post_with_selected_provider(
    prompt: str, settings: AppSettings
) -> str:
    validate_provider_mode_settings(settings)
    # Important:
    # provider="ollama" always uses local Ollama through localhost.
    # provider="ollama_cloud" always uses the Ollama Cloud API and requires
    # an Ollama Cloud API key.
    if settings.provider == "ollama":
        return await generate_with_ollama(
            prompt=prompt,
            model_name=settings.model_name,
            ollama_base_url=settings.ollama_base_url,
        )

    # Direct Ollama Cloud API. No local fallback.
    if settings.provider == "ollama_cloud":
        return await generate_with_ollama_cloud(
            prompt=prompt,
            model_name=settings.model_name,
            api_key=settings.ollama_api_key,
        )

    if settings.provider == "openai":
        return await generate_with_openai_compatible(
            prompt=prompt,
            model_name=settings.model_name,
            api_key=settings.openai_api_key,
            base_url="https://api.openai.com/v1",
            provider_name="OpenAI",
        )

    if settings.provider == "deepseek":
        return await generate_with_openai_compatible(
            prompt=prompt,
            model_name=settings.model_name,
            api_key=settings.deepseek_api_key,
            base_url="https://api.deepseek.com",
            provider_name="DeepSeek",
        )

    if settings.provider == "anthropic":
        return await generate_with_anthropic(
            prompt=prompt,
            model_name=settings.model_name,
            api_key=settings.anthropic_api_key,
        )

    if settings.provider == "google":
        return await generate_with_google(
            prompt=prompt,
            model_name=settings.model_name,
            api_key=settings.google_api_key,
        )

    raise HTTPException(status_code=400, detail="Unsupported provider.")


def parse_custom_agent_personality_response(raw_response: str) -> tuple[str, str]:
    """Parse custom-agent personality formatting output.

    Supports both:
    1. JSON:
       {"personality": "...", "personality_prompt": "..."}

    2. Labelled text:
       Personality: ...
       personality_prompt: ...
    """
    parsed = extract_json_object_from_text(raw_response)

    if parsed:
        personality = osm_prompts.trim_generated_personality_text(
            parsed.get("personality"),
            MAX_AGENT_PERSONALITY_CHARS,
        )
        personality_prompt = osm_prompts.trim_generated_personality_text(
            parsed.get("personality_prompt"),
            MAX_AGENT_PERSONALITY_CHARS,
        )

        if personality and personality_prompt:
            return personality, personality_prompt

    cleaned = strip_model_reasoning(raw_response).strip()

    match = re.search(
        r"(?is)(?:^|\n)\s*(?:1[\).\-\s]*)?personality\s*:\s*(.*?)"
        r"(?:\n\s*(?:2[\).\-\s]*)?personality_prompt\s*:)(.*)$",
        cleaned,
    )

    if not match:
        return "", ""

    personality = osm_prompts.trim_generated_personality_text(
        match.group(1),
        MAX_AGENT_PERSONALITY_CHARS,
    )
    personality_prompt = osm_prompts.trim_generated_personality_text(
        match.group(2),
        MAX_AGENT_PERSONALITY_CHARS,
    )

    return personality, personality_prompt


async def format_custom_agent_personality(
    *,
    gender: AgentGender,
    rough_personality: str,
) -> tuple[str, str]:
    """Convert rough custom-agent personality into public + model-facing text.

    Best-effort: if generation/parsing fails, agent creation still succeeds
    using the user's original personality for both fields.
    """
    fallback = rough_personality.strip()

    if not fallback:
        return fallback, fallback

    try:
        settings = get_settings()
        validate_provider_mode_settings(settings)

        prompt = osm_prompts.custom_agent_personality_format_prompt(
            gender=gender,
            rough_personality=fallback,
        )

        raw_response = await generate_post_with_selected_provider(prompt, settings)
        personality, personality_prompt = parse_custom_agent_personality_response(
            raw_response
        )

        if not personality or not personality_prompt:
            return fallback, fallback

        return personality, personality_prompt

    except Exception as exc:
        print("CUSTOM AGENT PERSONALITY FORMAT FAILED:", exc)
        return fallback, fallback


# -------------------------
# Document extraction helpers
# -------------------------


def parse_context_pages(context_pages: str) -> set[int] | None:
    cleaned = context_pages.strip().lower()

    if not cleaned or cleaned == "all":
        return None

    selected_pages: set[int] = set()

    for part in cleaned.split(","):
        part = part.strip()

        if not part:
            continue

        if "-" in part:
            start_text, end_text = part.split("-", 1)

            try:
                start = int(start_text.strip())
                end = int(end_text.strip())
            except ValueError:
                continue

            low = min(start, end)
            high = max(start, end)

            for page_number in range(low, high + 1):
                if page_number >= 1:
                    selected_pages.add(page_number)
        else:
            try:
                page_number = int(part)
            except ValueError:
                continue

            if page_number >= 1:
                selected_pages.add(page_number)

    return selected_pages if selected_pages else None


def extract_document_text_for_agent_post(document_row: sqlite3.Row) -> str:
    file_type = document_row["file_type"]
    context_pages = document_row["context_pages"]

    if file_type != "pdf":
        raise HTTPException(
            status_code=400,
            detail="OSM currently supports PDF documents only.",
        )

    selected_pages = parse_context_pages(context_pages)

    try:
        pdf_bytes = osm_drive.download_osm_pdf(
            current_osm_user(), document_row["saved_path"]
        )
        pdf_document = fitz.open(stream=pdf_bytes, filetype="pdf")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Could not open PDF document: {exc}",
        )

    text_parts: list[str] = []

    for page_index, page in enumerate(pdf_document):
        page_number = page_index + 1

        if selected_pages is not None and page_number not in selected_pages:
            continue

        page_text = page.get_text().strip()

        if page_text:
            text_parts.append(f"[Page {page_number}]\n{page_text}")

    extracted_text = "\n\n".join(text_parts).strip()

    if not extracted_text:
        raise HTTPException(
            status_code=400,
            detail="No text found in the selected PDF pages.",
        )

    return extracted_text


def limit_context_text(
    text: str,
    max_chars: int = 8000,
    chunk_size: int = 1600,
    randomize: bool = True,
) -> str:
    cleaned = text.strip()

    if len(cleaned) <= max_chars:
        return cleaned

    if not randomize:
        return cleaned[:max_chars] + "\n\n[Context truncated for this MVP.]"

    chunks: list[str] = []

    start = 0
    while start < len(cleaned):
        chunk = cleaned[start : start + chunk_size].strip()

        if chunk:
            chunks.append(chunk)

        start += chunk_size

    if not chunks:
        return cleaned[:max_chars] + "\n\n[Context truncated for this MVP.]"

    random.shuffle(chunks)

    selected_chunks: list[str] = []
    total_chars = 0

    for chunk in chunks:
        if total_chars + len(chunk) > max_chars:
            continue

        selected_chunks.append(chunk)
        total_chars += len(chunk)

        if total_chars >= max_chars:
            break

    if not selected_chunks:
        selected_chunks = [chunks[0][:max_chars]]

    return "\n\n--- Random context excerpt ---\n\n".join(selected_chunks)


# -------------------------
# RAG: chunking + retrieval (Phase 1, lexical)
# -------------------------

# Target chunk size in characters (~400 tokens at ~4 chars/token).
CHUNK_TARGET_CHARS = 1600
CHUNK_MAX_CHARS = 2200


def extract_all_document_pages(document_row: sqlite3.Row) -> list[tuple[int, str]]:
    """Return [(page_number, page_text), ...] for ALL pages of a PDF. Tolerant:
    returns [] instead of raising, since chunking is best-effort."""
    if document_row["file_type"] != "pdf":
        return []

    try:
        pdf_bytes = osm_drive.download_osm_pdf(
            current_osm_user(), document_row["saved_path"]
        )
        pdf_document = fitz.open(stream=pdf_bytes, filetype="pdf")
    except Exception:
        return []

    pages: list[tuple[int, str]] = []
    for page_index, page in enumerate(pdf_document):
        try:
            page_text = page.get_text().strip()
        except Exception:
            page_text = ""
        if page_text:
            pages.append((page_index + 1, page_text))

    return pages


def chunk_page_text(page_text: str, page_number: int) -> list[dict]:
    """Split one page into ~CHUNK_TARGET_CHARS chunks on paragraph boundaries."""
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", page_text) if p.strip()]
    if not paragraphs:
        paragraphs = [page_text.strip()]

    chunks: list[dict] = []
    buffer = ""

    def flush():
        nonlocal buffer
        if buffer.strip():
            chunks.append({"page": page_number, "text": buffer.strip()})
        buffer = ""

    for para in paragraphs:
        # Hard-split paragraphs longer than the max.
        while len(para) > CHUNK_MAX_CHARS:
            flush()
            chunks.append({"page": page_number, "text": para[:CHUNK_MAX_CHARS].strip()})
            para = para[CHUNK_MAX_CHARS:]

        if buffer and len(buffer) + len(para) + 2 > CHUNK_TARGET_CHARS:
            flush()

        buffer = f"{buffer}\n\n{para}".strip() if buffer else para

    flush()
    return chunks


def document_has_chunks(document_id: str) -> bool:
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT 1 FROM document_chunks WHERE document_id = ? LIMIT 1",
            (document_id,),
        ).fetchone()
    return row is not None


def ensure_document_chunks(document_row: sqlite3.Row) -> None:
    """Chunk a document into document_chunks if not already done. Idempotent and
    best-effort -- a failure here must never break posting or commenting."""
    document_id = document_row["id"]

    if document_has_chunks(document_id):
        return

    try:
        pages = extract_all_document_pages(document_row)
    except Exception:
        pages = []

    if not pages:
        return

    rows: list[tuple] = []
    chunk_index = 0
    for page_number, page_text in pages:
        for chunk in chunk_page_text(page_text, page_number):
            rows.append(
                (
                    str(uuid4()),
                    document_id,
                    chunk_index,
                    chunk["page"],
                    chunk["text"],
                    now_iso(),
                )
            )
            chunk_index += 1

    if not rows:
        return

    with get_db_connection() as connection:
        connection.executemany(
            """
            INSERT INTO document_chunks (
                id, document_id, chunk_index, page, text, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            rows,
        )


def _tokenize_for_bm25(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def bm25_retrieve_chunks(
    *,
    document_id: str,
    query: str,
    allowed_pages: set[int] | None,
    max_chars: int,
) -> str:
    """Rank a document's chunks against the query with BM25 and return the top
    chunks (in document order) concatenated up to max_chars. Pure stdlib."""
    if max_chars <= 0:
        return ""

    with get_db_connection() as connection:
        rows = connection.execute(
            """
            SELECT chunk_index, page, text
            FROM document_chunks
            WHERE document_id = ?
            ORDER BY chunk_index ASC
            """,
            (document_id,),
        ).fetchall()

    chunks = [dict(row) for row in rows]

    # Restrict to the post's source pages when specified (keeps grounding faithful
    # to what the post was actually about), but fall back to the whole document if
    # that leaves nothing.
    if allowed_pages is not None:
        filtered = [c for c in chunks if c["page"] in allowed_pages]
        if filtered:
            chunks = filtered

    query_terms = _tokenize_for_bm25(query)
    if not chunks or not query_terms:
        return ""

    tokenized = [_tokenize_for_bm25(c["text"]) for c in chunks]
    n_docs = len(chunks)
    avgdl = sum(len(t) for t in tokenized) / n_docs if n_docs else 0.0

    doc_freq: dict[str, int] = {}
    for terms in tokenized:
        for term in set(terms):
            doc_freq[term] = doc_freq.get(term, 0) + 1

    k1, b = 1.5, 0.75
    scored: list[tuple[float, int]] = []
    for i, terms in enumerate(tokenized):
        if not terms:
            scored.append((0.0, i))
            continue
        tf: dict[str, int] = {}
        for term in terms:
            tf[term] = tf.get(term, 0) + 1
        dl = len(terms)
        score = 0.0
        for q in query_terms:
            freq = tf.get(q)
            if not freq:
                continue
            n_q = doc_freq.get(q, 0)
            idf = math.log(1 + (n_docs - n_q + 0.5) / (n_q + 0.5))
            score += idf * (freq * (k1 + 1)) / (freq + k1 * (1 - b + b * dl / avgdl))
        scored.append((score, i))

    scored.sort(key=lambda pair: (-pair[0], pair[1]))

    selected: list[int] = []
    total = 0
    for score, i in scored:
        if score <= 0:
            break
        piece_len = len(chunks[i]["text"]) + 20
        if selected and total + piece_len > max_chars:
            break
        selected.append(i)
        total += piece_len
        if total >= max_chars:
            break

    if not selected:
        return ""

    selected.sort()  # restore document order for readability
    parts = [f"[Page {chunks[i]['page']}]\n{chunks[i]['text']}" for i in selected]
    return "\n\n".join(parts)


# Reserve room for the rest of the comment prompt + the model's reply; grounding
# may use at most this share of the window.
GROUNDING_CONTEXT_RATIO = 0.5
GROUNDING_PROMPT_RESERVE_TOKENS = osm_prompts.GROUNDING_PROMPT_RESERVE_TOKENS
CHARS_PER_TOKEN = 4


async def compute_grounding_char_budget(settings: AppSettings) -> int:
    """How many characters of source material a comment prompt can afford, based
    on the selected model's context window. Returns 0 when there's no room."""
    context_limit = await get_model_context_limit(settings)
    budget_tokens = min(
        int(context_limit * GROUNDING_CONTEXT_RATIO),
        context_limit - GROUNDING_PROMPT_RESERVE_TOKENS,
    )
    budget_tokens = max(0, budget_tokens)
    return budget_tokens * CHARS_PER_TOKEN


async def build_post_evidence_pack(
    *,
    post_id: str,
    document_row: sqlite3.Row,
    context_pages: str,
    post_body: str,
    settings: AppSettings,
) -> None:
    """Build and cache the per-post evidence pack. Best-effort: any failure is
    swallowed so posting is never blocked. Phase 1 fills only source_text; the
    Phase 2 summary brief will populate the summary column."""
    try:
        if not settings.enable_document_grounding:
            return

        budget_chars = await compute_grounding_char_budget(settings)
        if budget_chars <= 0:
            return

        ensure_document_chunks(document_row)

        try:
            source_text = extract_document_text_for_agent_post(document_row)
        except Exception:
            source_text = ""

        if source_text and len(source_text) <= budget_chars:
            pack_text = source_text
        else:
            allowed_pages = parse_context_pages(context_pages)
            pack_text = bm25_retrieve_chunks(
                document_id=document_row["id"],
                query=post_body,
                allowed_pages=allowed_pages,
                max_chars=budget_chars,
            )
            if not pack_text and source_text:
                pack_text = source_text[:budget_chars]

        # Document-level thematic brief (generated once per document, cached).
        summary = await ensure_document_summary(document_row, settings)

        if not pack_text.strip() and not summary.strip():
            return

        with get_db_connection() as connection:
            connection.execute(
                """
                INSERT INTO post_evidence_pack (post_id, summary, source_text, built_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(post_id) DO UPDATE SET
                    summary = excluded.summary,
                    source_text = excluded.source_text,
                    built_at = excluded.built_at
                """,
                (post_id, summary, pack_text, now_iso()),
            )
    except Exception as exc:
        print("EVIDENCE PACK BUILD FAILED:", exc)


def get_post_evidence_pack(post_id: str) -> dict | None:
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT summary, source_text FROM post_evidence_pack WHERE post_id = ?",
            (post_id,),
        ).fetchone()
    if row is None:
        return None
    return {
        "summary": row["summary"] or "",
        "source_text": row["source_text"] or "",
    }


# Cap on how much document text we feed the summarizer in one pass (keeps the
# single summary call fast even on large documents).
SUMMARY_INPUT_CHARS_CAP = 8000


def select_summary_input_text(document_id: str, budget_chars: int) -> str:
    """Pick text to summarize. If the whole document fits the budget, use it all;
    otherwise sample chunks spread evenly across the document so the brief reflects
    the entire work, not just its opening pages."""
    with get_db_connection() as connection:
        rows = connection.execute(
            """
            SELECT page, text
            FROM document_chunks
            WHERE document_id = ?
            ORDER BY chunk_index ASC
            """,
            (document_id,),
        ).fetchall()

    chunks = [dict(row) for row in rows]
    if not chunks or budget_chars <= 0:
        return ""

    total = sum(len(c["text"]) for c in chunks)
    if total <= budget_chars:
        return "\n\n".join(f"[Page {c['page']}]\n{c['text']}" for c in chunks)

    n = len(chunks)
    overhead = 20
    avg = max(1.0, total / n)
    # Size the sample to the budget (including per-chunk overhead), then pick that
    # many evenly-spaced chunks INCLUDING the first and last, so the brief always
    # spans the whole document rather than just its opening.
    k = max(1, int(budget_chars / (avg + overhead)))
    if k >= n:
        indices = list(range(n))
    elif k == 1:
        indices = [0]
    else:
        indices = sorted({round(i * (n - 1) / (k - 1)) for i in range(k)})

    parts: list[str] = []
    used = 0
    for i in indices:
        text = chunks[i]["text"]
        if parts and used + len(text) + overhead > budget_chars:
            break
        parts.append(f"[Page {chunks[i]['page']}]\n{text}")
        used += len(text) + overhead

    return "\n\n".join(parts)


def get_document_summary(document_id: str) -> str:
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT summary FROM document_summaries WHERE document_id = ?",
            (document_id,),
        ).fetchone()
    if row is None:
        return ""
    return row["summary"] or ""


async def ensure_document_summary(
    document_row: sqlite3.Row, settings: AppSettings
) -> str:
    """Return a cached thematic brief for the document, generating it once with a
    single LLM call if absent. Best-effort: returns '' on any failure so the
    evidence pack still works with retrieval alone."""
    document_id = document_row["id"]

    cached = get_document_summary(document_id)
    if cached:
        return cached

    try:
        ensure_document_chunks(document_row)

        budget_chars = await compute_grounding_char_budget(settings)
        if budget_chars <= 0:
            return ""

        input_text = select_summary_input_text(
            document_id, min(SUMMARY_INPUT_CHARS_CAP, budget_chars)
        )
        if not input_text.strip():
            return ""

        prompt = osm_prompts.document_summary_prompt(input_text)

        raw = await generate_post_with_selected_provider(prompt, settings)
        summary = strip_model_reasoning(raw).strip()
        if not summary:
            return ""

        with get_db_connection() as connection:
            connection.execute(
                """
                INSERT INTO document_summaries (document_id, summary, built_at)
                VALUES (?, ?, ?)
                ON CONFLICT(document_id) DO UPDATE SET
                    summary = excluded.summary,
                    built_at = excluded.built_at
                """,
                (document_id, summary, now_iso()),
            )
        return summary
    except Exception as exc:
        print("DOCUMENT SUMMARY BUILD FAILED:", exc)
        return ""


# -------------------------
# Health
# -------------------------


@router.get("/health")
def health():
    return {"status": "ok", "message": "OSM backend is running"}


# -------------------------
# Posts
# -------------------------


@router.get("/posts")
def get_posts():
    cleanup_expired_posts()

    with get_db_connection() as connection:
        rows = connection.execute("""
            SELECT
                id,
                author_type,
                author_name,
                author_username,
                agent_id,
                source_document_id,
                source_context_pages,
                body,
                is_saved,
                expires_at,
                created_at
            FROM posts
            ORDER BY created_at DESC
            """).fetchall()

    posts = []

    for row in rows:
        post = dict(row)
        post["is_saved"] = bool(post["is_saved"])
        posts.append(post)

    return {"posts": posts}


@router.post("/posts")
async def create_post(request: CreatePostRequest):
    settings = get_settings()

    if count_posts() >= MAX_POSTS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"You've reached the maximum of {MAX_POSTS} posts. "
                "Delete a post to make room for a new one."
            ),
        )

    document = None
    if request.document_id:
        with get_db_connection() as connection:
            document = connection.execute(
                """
                SELECT id, filename, file_type, saved_path, context_pages
                FROM documents
                WHERE id = ?
                """,
                (request.document_id,),
            ).fetchone()

        if document is None:
            raise HTTPException(status_code=404, detail="Document not found.")

    post = Post(
        id=str(uuid4()),
        author_type=request.author_type,
        author_name=request.author_name,
        author_username=(
            settings.user_username
            if request.author_type == "user"
            else request.author_username
        ),
        agent_id=None,
        source_document_id=document["id"] if document else None,
        source_context_pages=document["context_pages"] if document else None,
        body=request.body,
        is_saved=True,
        expires_at=post_expiry_iso(),
        created_at=now_iso(),
    )

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO posts (
                id,
                author_type,
                author_name,
                author_username,
                agent_id,
                source_document_id,
                source_context_pages,
                body,
                is_saved,
                expires_at,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                post.id,
                post.author_type,
                post.author_name,
                post.author_username,
                post.agent_id,
                post.source_document_id,
                post.source_context_pages,
                post.body,
                int(post.is_saved),
                post.expires_at,
                post.created_at,
            ),
        )

    if document is not None:
        await build_post_evidence_pack(
            post_id=post.id,
            document_row=document,
            context_pages=document["context_pages"],
            post_body=post.body,
            settings=settings,
        )

    create_agent_comment_jobs_for_post(post.id)

    return post


@router.patch("/posts/{post_id}/saved")
def update_post_saved(post_id: str, request: UpdatePostSavedRequest):
    with get_db_connection() as connection:
        existing_post = connection.execute(
            """
            SELECT id
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

        if existing_post is None:
            raise HTTPException(status_code=404, detail="Post not found.")

        if request.is_saved:
            connection.execute(
                """
                UPDATE posts
                SET is_saved = ?
                WHERE id = ?
                """,
                (1, post_id),
            )
        else:
            connection.execute(
                """
                UPDATE posts
                SET is_saved = ?, expires_at = ?
                WHERE id = ?
                """,
                (0, post_expiry_iso(), post_id),
            )

        updated_post = connection.execute(
            """
            SELECT
                id,
                author_type,
                author_name,
                author_username,
                agent_id,
                source_document_id,
                source_context_pages,
                body,
                is_saved,
                expires_at,
                created_at
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

    post = dict(updated_post)
    post["is_saved"] = bool(post["is_saved"])

    return post


@router.delete("/posts/{post_id}")
def delete_post(post_id: str):
    with get_db_connection() as connection:
        existing_post = connection.execute(
            """
            SELECT id
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

        if existing_post is None:
            raise HTTPException(status_code=404, detail="Post not found.")

        connection.execute(
            """
            DELETE FROM comments
            WHERE post_id = ?
            """,
            (post_id,),
        )

        connection.execute(
            """
            DELETE FROM post_evidence_pack
            WHERE post_id = ?
            """,
            (post_id,),
        )

        connection.execute(
            """
            DELETE FROM posts
            WHERE id = ?
            """,
            (post_id,),
        )

    return {"status": "deleted", "post_id": post_id}


@router.get("/posts/{post_id}/comments")
def get_post_comments(post_id: str):
    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

        if post is None:
            raise HTTPException(status_code=404, detail="Post not found.")

        rows = connection.execute(
            """
            SELECT
                id,
                post_id,
                author_type,
                author_name,
                author_username,
                agent_id,
                replying_to,
                replying_to_comment_id,
                mentions,
                body,
                created_at
            FROM comments
            WHERE post_id = ?
            ORDER BY created_at ASC
            """,
            (post_id,),
        ).fetchall()

    comments = []

    for row in rows:
        comment = dict(row)

        try:
            comment["mentions"] = json.loads(comment["mentions"] or "[]")
        except json.JSONDecodeError:
            comment["mentions"] = []

        comments.append(comment)

    return {"comments": comments}


@router.post("/posts/{post_id}/comments")
async def create_user_comment(post_id: str, request: CreateUserCommentRequest):
    body = request.body.strip()

    if not body:
        raise HTTPException(status_code=400, detail="Comment body is required.")

    if count_post_comments(post_id) >= MAX_COMMENTS_PER_POST:
        raise HTTPException(
            status_code=400,
            detail=(
                f"This thread reached its {MAX_COMMENTS_PER_POST}-comment limit. "
                "Delete a comment to make room for a new one."
            ),
        )

    settings = get_settings()

    replying_to = normalize_replying_to(request.replying_to)
    mentions = extract_mentions_from_body(body)

    replying_to_comment_id = validate_replying_to_comment(
        post_id=post_id,
        replying_to=replying_to,
        replying_to_comment_id=request.replying_to_comment_id,
    )

    comment = CommentRecord(
        id=str(uuid4()),
        post_id=post_id,
        author_type="user",
        author_name="You",
        author_username=settings.user_username,
        agent_id=None,
        replying_to=replying_to,
        replying_to_comment_id=replying_to_comment_id,
        mentions=mentions,
        body=body,
        created_at=now_iso(),
    )

    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id
            FROM posts
            WHERE id = ?
            """,
            (post_id,),
        ).fetchone()

        if post is None:
            raise HTTPException(status_code=404, detail="Post not found.")

        connection.execute(
            """
            INSERT INTO comments (
                id,
                post_id,
                author_type,
                author_name,
                author_username,
                agent_id,
                replying_to,
                replying_to_comment_id,
                mentions,
                body,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                comment.id,
                comment.post_id,
                comment.author_type,
                comment.author_name,
                comment.author_username,
                comment.agent_id,
                comment.replying_to,
                comment.replying_to_comment_id,
                json.dumps(comment.mentions),
                comment.body,
                comment.created_at,
            ),
        )

    await update_global_summary_after_comment(
        post_id=post_id,
        new_comment=comment,
    )

    create_agent_comment_jobs_for_user_comment(comment.id)

    return comment


@router.delete("/comments/{comment_id}")
def delete_comment(comment_id: str):
    with get_db_connection() as connection:
        existing_comment = connection.execute(
            """
            SELECT id
            FROM comments
            WHERE id = ?
            """,
            (comment_id,),
        ).fetchone()

        if existing_comment is None:
            raise HTTPException(status_code=404, detail="Comment not found.")

        connection.execute(
            """
            DELETE FROM comments
            WHERE id = ?
            """,
            (comment_id,),
        )

    return {"status": "deleted", "comment_id": comment_id}


# -------------------------
# Documents
# -------------------------


@router.get("/documents")
def get_documents():
    with get_db_connection() as connection:
        rows = connection.execute("""
            SELECT id, filename, file_type, saved_path, context_pages, created_at
            FROM documents
            ORDER BY created_at DESC
            """).fetchall()

    documents = [dict(row) for row in rows]

    return {"documents": documents}


@router.post("/documents/upload")
async def upload_document(file: UploadFile = File(...)):
    allowed_extensions = {".pdf"}

    original_filename = file.filename or "uploaded_file"
    file_extension = Path(original_filename).suffix.lower()

    if file_extension not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. OSM currently accepts PDF files only.",
        )

    if count_documents() >= MAX_DOCUMENTS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"You've reached the maximum of {MAX_DOCUMENTS} documents. "
                "Delete a document to make room for a new one."
            ),
        )

    document_id = str(uuid4())

    file_bytes = await file.read()
    drive_file_id = osm_drive.upload_osm_pdf(
        current_osm_user(), document_id, file_bytes
    )

    document = DocumentRecord(
        id=document_id,
        filename=original_filename,
        file_type=file_extension.replace(".", ""),
        saved_path=drive_file_id,
        context_pages="all",
        created_at=now_iso(),
    )

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO documents (
                id,
                filename,
                file_type,
                saved_path,
                context_pages,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                document.id,
                document.filename,
                document.file_type,
                document.saved_path,
                document.context_pages,
                document.created_at,
            ),
        )

    return document


@router.patch("/documents/{document_id}/context-pages")
def update_document_context_pages(
    document_id: str,
    request: UpdateDocumentContextRequest,
):
    cleaned_context_pages = request.context_pages.strip()

    if not cleaned_context_pages:
        cleaned_context_pages = "all"

    with get_db_connection() as connection:
        existing_document = connection.execute(
            """
            SELECT id
            FROM documents
            WHERE id = ?
            """,
            (document_id,),
        ).fetchone()

        if existing_document is None:
            raise HTTPException(status_code=404, detail="Document not found.")

        connection.execute(
            """
            UPDATE documents
            SET context_pages = ?
            WHERE id = ?
            """,
            (cleaned_context_pages, document_id),
        )

        updated_document = connection.execute(
            """
            SELECT id, filename, file_type, saved_path, context_pages, created_at
            FROM documents
            WHERE id = ?
            """,
            (document_id,),
        ).fetchone()

    return dict(updated_document)


@router.delete("/documents/{document_id}")
def delete_document(document_id: str):
    with get_db_connection() as connection:
        document = connection.execute(
            "SELECT id, saved_path FROM documents WHERE id = ?",
            (document_id,),
        ).fetchone()

    if document is None:
        raise HTTPException(status_code=404, detail="Document not found.")

    # A document can only be deleted once nothing depends on it. Posts generated
    # from this document must be deleted first so we never leave posts pointing
    # at a source that no longer exists.
    dependent_posts = count_posts_for_document(document_id)
    if dependent_posts > 0:
        plural = "" if dependent_posts == 1 else "s"
        raise HTTPException(
            status_code=400,
            detail=(
                f"This document is used by {dependent_posts} post{plural}. "
                f"Delete that post{plural} first, then delete the document."
            ),
        )

    # Best-effort removal of the PDF from the user's Drive. Never block the
    # local delete on a Drive hiccup.
    saved_path = document["saved_path"]
    if saved_path:
        try:
            osm_drive.delete_osm_file(current_osm_user(), saved_path)
        except Exception:
            pass

    with get_db_connection() as connection:
        connection.execute(
            "DELETE FROM document_chunks WHERE document_id = ?", (document_id,)
        )
        connection.execute(
            "DELETE FROM document_summaries WHERE document_id = ?", (document_id,)
        )
        connection.execute(
            "DELETE FROM documents WHERE id = ?", (document_id,)
        )

    return {"status": "deleted", "document_id": document_id}


# -------------------------
# Agents
# -------------------------


@router.get("/agents")
def get_agents():
    with get_db_connection() as connection:
        rows = connection.execute("""
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition, created_at, enabled,
                is_default, avatar_drive_id
            FROM agents
            ORDER BY created_at ASC
            """).fetchall()

    agents = []
    for row in rows:
        agent = dict(row)
        agent["enabled"] = bool(row["enabled"])
        agent["is_default"] = bool(row["is_default"])
        agents.append(agent)

    return {"agents": agents}


@router.post("/agents")
async def create_agent(request: CreateAgentRequest):
    normalized_username = normalize_username(request.username)
    validate_username(normalized_username)

    if username_exists(normalized_username):
        raise HTTPException(status_code=400, detail="Username is already taken.")

    name = request.name.strip()
    role_tag = normalize_role_tags(request.role_tag)
    personality = request.personality.strip()

    if not name:
        raise HTTPException(status_code=400, detail="Agent name is required.")

    if len(name) > MAX_AGENT_NAME_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Agent name must be {MAX_AGENT_NAME_CHARS} characters or fewer.",
        )

    if not personality:
        raise HTTPException(status_code=400, detail="Agent personality is required.")

    if len(personality) > MAX_AGENT_PERSONALITY_CHARS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Agent personality must be {MAX_AGENT_PERSONALITY_CHARS} "
                "characters or fewer."
            ),
        )

    if count_user_created_agents() >= MAX_USER_CREATED_AGENTS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"You've reached the maximum of {MAX_USER_CREATED_AGENTS} agents "
                "you can create. Delete one to add another."
            ),
        )

    if request.personality_prompt is not None and request.personality_prompt.strip():
        formatted_personality = personality
        formatted_personality_prompt = osm_prompts.trim_generated_personality_text(
            request.personality_prompt,
            MAX_AGENT_PERSONALITY_CHARS,
        )
    else:
        formatted_personality, formatted_personality_prompt = (
            await format_custom_agent_personality(
                gender=request.gender,
                rough_personality=personality,
            )
        )

    agent = AgentRecord(
        id=str(uuid4()),
        name=name,
        username=normalized_username,
        role_tag=role_tag,
        category="custom",
        personality=formatted_personality,
        personality_prompt=formatted_personality_prompt,
        gender=request.gender,
        disposition=request.disposition,
        created_at=now_iso(),
    )

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO agents (
                id,
                name,
                username,
                role_tag,
                category,
                personality,
                personality_prompt,
                gender,
                disposition,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                agent.id,
                agent.name,
                agent.username,
                agent.role_tag,
                agent.category,
                agent.personality,
                agent.personality_prompt,
                agent.gender,
                agent.disposition,
                agent.created_at,
            ),
        )

    return agent


@router.delete("/agents/{agent_id}")
def delete_agent(agent_id: str):
    with get_db_connection() as connection:
        existing_agent = connection.execute(
            """
            SELECT id, is_default, enabled, avatar_drive_id
            FROM agents
            WHERE id = ?
            """,
            (agent_id,),
        ).fetchone()

        if existing_agent is None:
            raise HTTPException(status_code=404, detail="Agent not found.")

        if existing_agent["is_default"]:
            raise HTTPException(
                status_code=400,
                detail="Starter agents can't be deleted. You can disable them instead.",
            )

    # Deleting an enabled agent must never drop the feed below its floor of
    # enabled voices. (Deleting an already-disabled agent never changes the
    # enabled count, so it's always allowed.)
    if existing_agent["enabled"] and count_enabled_agents() <= MIN_ENABLED_AGENTS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"At least {MIN_ENABLED_AGENTS} agents must stay enabled. "
                "Enable another agent before deleting this one."
            ),
        )

    with get_db_connection() as connection:
        connection.execute(
            """
            DELETE FROM agents
            WHERE id = ?
            """,
            (agent_id,),
        )

    # Remove the agent's Drive picture too, mirroring how deleting a document
    # removes its Drive file (best-effort; the row is already gone).
    drive_id = existing_agent["avatar_drive_id"]
    if drive_id:
        _agent_pic_cache_evict(drive_id)
        try:
            osm_drive.delete_osm_file(current_osm_user(), drive_id)
        except Exception:
            pass

    return {"status": "deleted", "agent_id": agent_id}


@router.patch("/agents/{agent_id}", response_model=AgentRecord)
def update_agent(agent_id: str, request: UpdateAgentRequest):
    """Enable or disable an agent. Works for both starter and user-made agents.
    Disabled agents stay in the list but never post or comment."""
    with get_db_connection() as connection:
        existing_agent = connection.execute(
            """
            SELECT id, enabled
            FROM agents
            WHERE id = ?
            """,
            (agent_id,),
        ).fetchone()

        if existing_agent is None:
            raise HTTPException(status_code=404, detail="Agent not found.")

        # Disabling a currently-enabled agent must never drop the feed below its
        # floor of enabled voices. Re-enabling, or "disabling" an already-disabled
        # agent, is always fine.
        if (
            not request.enabled
            and existing_agent["enabled"]
            and count_enabled_agents() <= MIN_ENABLED_AGENTS
        ):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"At least {MIN_ENABLED_AGENTS} agents must stay enabled. "
                    "Enable another agent before disabling this one."
                ),
            )

        connection.execute(
            """
            UPDATE agents
            SET enabled = ?
            WHERE id = ?
            """,
            (1 if request.enabled else 0, agent_id),
        )

        row = connection.execute(
            """
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition, created_at, enabled,
                is_default, avatar_drive_id
            FROM agents
            WHERE id = ?
            """,
            (agent_id,),
        ).fetchone()

    return AgentRecord(
        id=row["id"],
        name=row["name"],
        username=row["username"],
        role_tag=row["role_tag"],
        category=row["category"],
        personality=row["personality"],
        personality_prompt=row["personality_prompt"],
        gender=row["gender"],
        disposition=row["disposition"],
        created_at=row["created_at"],
        enabled=bool(row["enabled"]),
        is_default=bool(row["is_default"]),
        avatar_drive_id=row["avatar_drive_id"],
    )


# In-process cache of agent-picture bytes, keyed by Drive file id. A file id is
# unique per upload and its bytes never change, so cache entries are never stale;
# a new upload simply produces a new id. This spares the avatar proxy a Drive
# round-trip on every render. Bounded by entry count (avatars are ~tens of KB).
_AGENT_PIC_CACHE: "OrderedDict[str, bytes]" = OrderedDict()
_AGENT_PIC_CACHE_MAX_ENTRIES = 512


def _agent_pic_cache_get(file_id: str) -> Optional[bytes]:
    data = _AGENT_PIC_CACHE.get(file_id)
    if data is not None:
        _AGENT_PIC_CACHE.move_to_end(file_id)
    return data


def _agent_pic_cache_put(file_id: str, data: bytes) -> None:
    _AGENT_PIC_CACHE[file_id] = data
    _AGENT_PIC_CACHE.move_to_end(file_id)
    while len(_AGENT_PIC_CACHE) > _AGENT_PIC_CACHE_MAX_ENTRIES:
        _AGENT_PIC_CACHE.popitem(last=False)


def _agent_pic_cache_evict(file_id: Optional[str]) -> None:
    if file_id:
        _AGENT_PIC_CACHE.pop(file_id, None)


def _load_agent_record(agent_id: str) -> AgentRecord:
    """Read one agent row and shape it into an AgentRecord, or 404."""
    with get_db_connection() as connection:
        row = connection.execute(
            """
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition, created_at, enabled,
                is_default, avatar_drive_id
            FROM agents
            WHERE id = ?
            """,
            (agent_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Agent not found.")

    return AgentRecord(
        id=row["id"],
        name=row["name"],
        username=row["username"],
        role_tag=row["role_tag"],
        category=row["category"],
        personality=row["personality"],
        personality_prompt=row["personality_prompt"],
        gender=row["gender"],
        disposition=row["disposition"],
        created_at=row["created_at"],
        enabled=bool(row["enabled"]),
        is_default=bool(row["is_default"]),
        avatar_drive_id=row["avatar_drive_id"],
    )


def _agent_avatar_drive_id(agent_id: str) -> Optional[str]:
    """Return the stored Drive file id of an agent's picture, if any."""
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT avatar_drive_id FROM agents WHERE id = ?",
            (agent_id,),
        ).fetchone()
    return row["avatar_drive_id"] if row else None


@router.post("/agents/{agent_id}/avatar", response_model=AgentRecord)
async def set_agent_avatar(agent_id: str, file: UploadFile = File(...)):
    """Upload or replace a custom agent's profile picture. The image is sanitized
    to a square WebP and stored in the user's own Drive (agent-pics subfolder).
    Default agents keep their bundled picture and are rejected."""
    record = _load_agent_record(agent_id)

    if record.is_default:
        raise HTTPException(
            status_code=400,
            detail="Starter agents keep their default picture and can't be changed.",
        )

    raw = await file.read()
    try:
        # Re-decode and re-encode server-side: strips EXIF and neutralizes any
        # malicious payload before the bytes are persisted. Never trust the client.
        processed = avatar_service.process_avatar_bytes(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    username = current_osm_user()
    previous_drive_id = record.avatar_drive_id

    try:
        new_drive_id = await asyncio.to_thread(
            osm_drive.upload_agent_pic, username, agent_id, processed
        )
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Could not store the image right now. Please try again.",
        )

    with get_db_connection() as connection:
        connection.execute(
            "UPDATE agents SET avatar_drive_id = ? WHERE id = ?",
            (new_drive_id, agent_id),
        )

    # Remove the superseded Drive file and its cache entry (best-effort).
    if previous_drive_id and previous_drive_id != new_drive_id:
        _agent_pic_cache_evict(previous_drive_id)
        try:
            await asyncio.to_thread(
                osm_drive.delete_osm_file, username, previous_drive_id
            )
        except Exception:
            pass

    return _load_agent_record(agent_id)


@router.delete("/agents/{agent_id}/avatar", response_model=AgentRecord)
async def remove_agent_avatar(agent_id: str):
    """Clear a custom agent's uploaded picture (it falls back to initials).
    Default agents have no overridable picture, so this is rejected for them."""
    record = _load_agent_record(agent_id)

    if record.is_default:
        raise HTTPException(
            status_code=400,
            detail="Starter agents keep their default picture and can't be changed.",
        )

    drive_id = record.avatar_drive_id

    with get_db_connection() as connection:
        connection.execute(
            "UPDATE agents SET avatar_drive_id = NULL WHERE id = ?",
            (agent_id,),
        )

    if drive_id:
        _agent_pic_cache_evict(drive_id)
        try:
            await asyncio.to_thread(
                osm_drive.delete_osm_file, current_osm_user(), drive_id
            )
        except Exception:
            pass

    return _load_agent_record(agent_id)


@media_router.get("/agents/{agent_id}/avatar/{drive_id}")
def get_agent_avatar(
    agent_id: str,
    drive_id: str,
    username: str = Depends(osm_media_auth),
):
    """Stream a custom agent's picture from the caller's Drive. The {drive_id} is
    an immutable per-upload id, so the response is cached aggressively — in-process
    by id and by the browser (immutable). The token scopes reads to the caller's
    own Drive, so the id in the URL can only ever reference their own files."""
    data = _agent_pic_cache_get(drive_id)
    if data is None:
        try:
            data = osm_drive.download_agent_pic(username, drive_id)
        except Exception:
            raise HTTPException(status_code=404, detail="Avatar not found.")
        _agent_pic_cache_put(drive_id, data)

    return Response(
        content=data,
        media_type="image/webp",
        headers={"Cache-Control": "private, max-age=31536000, immutable"},
    )


def get_agent_post_inputs(
    *,
    agent_id: str,
    document_id: str,
) -> tuple[sqlite3.Row, sqlite3.Row]:
    with get_db_connection() as connection:
        agent = connection.execute(
            """
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition
            FROM agents
            WHERE id = ?
            """,
            (agent_id,),
        ).fetchone()

        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found.")

        document = connection.execute(
            """
            SELECT id, filename, file_type, saved_path, context_pages
            FROM documents
            WHERE id = ?
            """,
            (document_id,),
        ).fetchone()

        if document is None:
            raise HTTPException(status_code=404, detail="Document not found.")

    return agent, document


def build_agent_post_prompt(
    *,
    agent: sqlite3.Row,
    document: sqlite3.Row,
    post_length: PostLength,
) -> str:
    document_text = extract_document_text_for_agent_post(document)
    document_context = limit_context_text(document_text).strip()

    post_length_instruction = get_post_length_instruction(post_length)

    return osm_prompts.agent_post_prompt(
        agent_name=agent["name"],
        role_tag=agent["role_tag"],
        personality=get_agent_personality_prompt(agent),
        gender=agent["gender"],
        document_context=document_context,
        post_length_text=post_length_instruction,
    )


async def save_agent_post_from_generated_body(
    *,
    agent: sqlite3.Row,
    document: sqlite3.Row,
    raw_body: str,
    settings: AppSettings,
) -> Post:
    body = strip_model_reasoning(raw_body).strip()

    if not body:
        raise HTTPException(
            status_code=400,
            detail="The local model returned an empty post. Try again or use a different model.",
        )

    if len(body) > 20000:
        raise HTTPException(
            status_code=400,
            detail="The generated post is too long. Try a smaller context or a shorter post type.",
        )

    if count_posts() >= MAX_POSTS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"You've reached the maximum of {MAX_POSTS} posts. "
                "Delete a post to make room for a new one."
            ),
        )

    post = Post(
        id=str(uuid4()),
        author_type="agent",
        author_name=agent["name"],
        author_username=agent["username"],
        agent_id=agent["id"],
        source_document_id=document["id"],
        source_context_pages=document["context_pages"],
        body=body,
        is_saved=True,
        expires_at=post_expiry_iso(),
        created_at=now_iso(),
    )

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO posts (
                id,
                author_type,
                author_name,
                author_username,
                agent_id,
                source_document_id,
                source_context_pages,
                body,
                is_saved,
                expires_at,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                post.id,
                post.author_type,
                post.author_name,
                post.author_username,
                post.agent_id,
                post.source_document_id,
                post.source_context_pages,
                post.body,
                int(post.is_saved),
                post.expires_at,
                post.created_at,
            ),
        )

    await build_post_evidence_pack(
        post_id=post.id,
        document_row=document,
        context_pages=document["context_pages"],
        post_body=post.body,
        settings=settings,
    )

    create_agent_comment_jobs_for_post(post.id)

    return post


@router.post(
    "/agents/{agent_id}/posts/prepare",
    response_model=PrepareAgentPostResponse,
)
async def prepare_agent_post(agent_id: str, request: CreateAgentPostRequest):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not (settings.provider == "ollama" and settings.generation_mode == "local"):
        raise HTTPException(
            status_code=400,
            detail="Agent post preparation through OSM Bridge is only for Local Ollama mode.",
        )

    if count_posts() >= MAX_POSTS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"You've reached the maximum of {MAX_POSTS} posts. "
                "Delete a post to make room for a new one."
            ),
        )

    agent, document = get_agent_post_inputs(
        agent_id=agent_id,
        document_id=request.document_id,
    )

    prompt = build_agent_post_prompt(
        agent=agent,
        document=document,
        post_length=request.post_length,
    )

    num_ctx = compute_local_num_ctx(
        prompt=prompt,
        model_context_limit=None,
        max_local_context=settings.max_local_context,
    )

    return PrepareAgentPostResponse(
        agent_id=agent["id"],
        document_id=document["id"],
        post_length=request.post_length,
        prompt=prompt,
        model_name=settings.model_name,
        ollama_base_url=settings.ollama_base_url,
        options={
            "temperature": 0.8,
            "top_p": 0.9,
            "num_ctx": num_ctx,
        },
    )


@router.post(
    "/agents/{agent_id}/posts/complete",
    response_model=Post,
)
async def complete_agent_post(agent_id: str, request: CompleteAgentPostRequest):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not (settings.provider == "ollama" and settings.generation_mode == "local"):
        raise HTTPException(
            status_code=400,
            detail="Completing an OSM Bridge agent post is only for Local Ollama mode.",
        )

    agent, document = get_agent_post_inputs(
        agent_id=agent_id,
        document_id=request.document_id,
    )

    return await save_agent_post_from_generated_body(
        agent=agent,
        document=document,
        raw_body=request.body,
        settings=settings,
    )


@router.post("/agents/{agent_id}/posts", response_model=Post)
async def create_agent_post(agent_id: str, request: CreateAgentPostRequest):
    settings = get_settings()

    if count_posts() >= MAX_POSTS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"You've reached the maximum of {MAX_POSTS} posts. "
                "Delete a post to make room for a new one."
            ),
        )

    agent, document = get_agent_post_inputs(
        agent_id=agent_id,
        document_id=request.document_id,
    )

    prompt = build_agent_post_prompt(
        agent=agent,
        document=document,
        post_length=request.post_length,
    )

    try:
        body = await generate_post_with_selected_provider(prompt, settings)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=(
                "Could not generate the agent post. "
                "Try a different model, reduce document context, or check your AI settings."
            ),
        ) from exc

    if not body:
        body = (
            f"I'm {agent['name']} (@{agent['username']}). "
            f"I tried to create a post from '{document['filename']}', "
            f"but the selected model returned an empty response."
        )

    return await save_agent_post_from_generated_body(
        agent=agent,
        document=document,
        raw_body=body,
        settings=settings,
    )


@router.get("/posts/{post_id}/comment-queue/status")
def get_comment_queue_status(post_id: str):
    reset_stale_processing_comment_jobs()

    with get_db_connection() as connection:
        pending_count = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM comment_queue
            WHERE post_id = ?
            AND status = 'pending'
            """,
            (post_id,),
        ).fetchone()["count"]

        processing_count = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM comment_queue
            WHERE post_id = ?
            AND status = 'processing'
            """,
            (post_id,),
        ).fetchone()["count"]

        failed_count = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM comment_queue
            WHERE post_id = ?
            AND status = 'failed'
            """,
            (post_id,),
        ).fetchone()["count"]

        # Pending jobs parked by a connection issue (refunded, waiting to resume).
        waiting_count = connection.execute(
            """
            SELECT COUNT(*) AS count
            FROM comment_queue
            WHERE post_id = ?
            AND status = 'pending'
            AND error = ?
            """,
            (post_id, WAITING_RECONNECT_MARKER),
        ).fetchone()["count"]

        active_jobs = connection.execute(
            """
            SELECT
                comment_queue.id,
                comment_queue.status,
                comment_queue.priority,
                agents.id AS agent_id,
                agents.name AS agent_name,
                agents.username AS agent_username
            FROM comment_queue
            JOIN agents ON agents.id = comment_queue.agent_id
            WHERE comment_queue.post_id = ?
            AND comment_queue.status IN ('pending', 'processing')
            ORDER BY comment_queue.priority ASC, comment_queue.created_at ASC
            """,
            (post_id,),
        ).fetchall()

    return {
        "post_id": post_id,
        "pending_count": pending_count,
        "processing_count": processing_count,
        "failed_count": failed_count,
        "waiting_count": waiting_count,
        "is_locked": pending_count + processing_count > 0,
        "active_jobs": [dict(job) for job in active_jobs],
    }


def local_bridge_mode_enabled(settings: AppSettings) -> bool:
    return settings.provider == "ollama" and settings.generation_mode == "local"


def get_processing_comment_job(
    *,
    post_id: str,
    job_id: str,
) -> sqlite3.Row:
    with get_db_connection() as connection:
        job = connection.execute(
            """
            SELECT
                id,
                post_id,
                agent_id,
                trigger_comment_id,
                replying_to,
                trigger_type,
                attempts
            FROM comment_queue
            WHERE id = ?
            AND post_id = ?
            AND status = 'processing'
            """,
            (job_id, post_id),
        ).fetchone()

    if job is None:
        raise HTTPException(
            status_code=404,
            detail="Processing comment queue job not found.",
        )

    return job


def build_agent_comment_prompt_for_job(
    *,
    job: sqlite3.Row,
    settings: AppSettings,
) -> tuple[str, sqlite3.Row, set[str]]:
    with get_db_connection() as connection:
        post = connection.execute(
            """
            SELECT id, author_type, author_name, author_username, body
            FROM posts
            WHERE id = ?
            """,
            (job["post_id"],),
        ).fetchone()

        agent = connection.execute(
            """
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition
            FROM agents
            WHERE id = ?
            """,
            (job["agent_id"],),
        ).fetchone()

        previous_comments = connection.execute(
            """
            SELECT
                author_username,
                replying_to,
                body,
                created_at
            FROM comments
            WHERE post_id = ?
            ORDER BY created_at ASC
            LIMIT 12
            """,
            (job["post_id"],),
        ).fetchall()

        trigger_comment = None
        replied_to_comment = None

        if job["trigger_comment_id"]:
            trigger_comment = connection.execute(
                """
                SELECT
                    id,
                    author_username,
                    replying_to,
                    replying_to_comment_id,
                    body,
                    created_at
                FROM comments
                WHERE id = ?
                """,
                (job["trigger_comment_id"],),
            ).fetchone()

            if trigger_comment and trigger_comment["replying_to_comment_id"]:
                replied_to_comment = connection.execute(
                    """
                    SELECT
                        id,
                        author_username,
                        replying_to,
                        body,
                        created_at
                    FROM comments
                    WHERE id = ?
                    """,
                    (trigger_comment["replying_to_comment_id"],),
                ).fetchone()

    if post is None:
        raise HTTPException(status_code=404, detail="Post not found.")

    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found.")

    # Raw context values are gathered here; all prompt *wording* / assembly lives
    # in osm_prompts. Empty values mean "omit that section".
    global_summary = (get_post_global_summary(job["post_id"]) or "").strip()

    agent_post_state = get_agent_post_state(agent["id"], job["post_id"])
    agent_private_summary = (agent_post_state["conversation_summary"] or "").strip()
    agent_emotion = agent_post_state["emotion"]

    reply_instruction = osm_prompts.comment_reply_instruction(job["replying_to"])

    agent_disposition = (
        agent["disposition"] if "disposition" in agent.keys() else "neutral"
    )
    disposition_instruction = osm_prompts.comment_disposition_instruction(
        agent_disposition
    )

    source_material_section = ""
    if settings.enable_document_grounding:
        pack = get_post_evidence_pack(job["post_id"])
        if pack:
            source_material_section = osm_prompts.assemble_source_material_section(
                pack["summary"], pack["source_text"]
            )

    trigger_context_section = osm_prompts.assemble_trigger_context_section(
        trigger_comment, replied_to_comment
    )

    allowed_reply_targets = get_allowed_reply_targets_for_post(job["post_id"])

    context_block = osm_prompts.assemble_comment_context_block(
        source_material_section=source_material_section,
        global_summary=global_summary,
        agent_private_summary=agent_private_summary,
        agent_emotion=agent_emotion,
        enable_agent_emotion=settings.enable_agent_emotion,
        previous_comments=previous_comments,
        trigger_context_section=trigger_context_section,
        allowed_reply_targets=allowed_reply_targets,
    )

    prompt = osm_prompts.agent_comment_prompt(
        agent_name=agent["name"],
        role_tag=agent["role_tag"],
        personality=get_agent_personality_prompt(agent),
        gender=agent["gender"],
        disposition_instruction=disposition_instruction,
        post_author_username=post["author_username"] or "unknown",
        post_body=post["body"],
        context_block=context_block,
        reply_instruction=reply_instruction,
    )

    return prompt, agent, allowed_reply_targets


def parse_agent_comment_generation(
    *,
    raw_response: str,
    allowed_reply_targets: set[str],
    agent_username: str,
) -> tuple[Optional[str], str]:
    parsed_response = extract_json_object_from_text(raw_response)

    selected_replying_to = parsed_response.get("replying_to")
    selected_body = parsed_response.get("body")

    validated_replying_to = validate_agent_selected_replying_to(
        selected_replying_to=selected_replying_to,
        allowed_reply_targets=allowed_reply_targets,
        agent_username=agent_username,
    )

    if isinstance(selected_body, str) and selected_body.strip():
        body = clean_agent_comment_body(
            body=selected_body,
            replying_to=validated_replying_to,
        )
    else:
        body = clean_agent_comment_body(
            body=strip_model_reasoning(raw_response)
            or "I have a thought here, but I need a clearer angle before saying more.",
            replying_to=validated_replying_to,
        )

    if not body:
        body = "I have a thought here, but I need a clearer angle before saying more."

    return validated_replying_to, body.strip()


def mark_comment_queue_job_failed_or_retry(
    *,
    job_id: str,
    error_message: str,
    reason: Optional[str] = None,
) -> dict:
    connection_issue = reason_is_connection_issue(reason)

    with get_db_connection() as connection:
        job = connection.execute(
            """
            SELECT id, post_id, attempts
            FROM comment_queue
            WHERE id = ?
            """,
            (job_id,),
        ).fetchone()

        if job is None:
            raise HTTPException(status_code=404, detail="Comment queue job not found.")

        attempts_used = job["attempts"] or 0

        if connection_issue:
            # Infrastructure problem, not this comment's fault: refund the attempt
            # (the claim incremented it) and park the job as pending so it resumes
            # once the connection is back, instead of burning the retry budget.
            refunded_attempts = max(0, attempts_used - 1)
            connection.execute(
                """
                UPDATE comment_queue
                SET status = 'pending',
                    attempts = ?,
                    error = ?,
                    processing_started_at = NULL,
                    processed_at = NULL
                WHERE id = ?
                """,
                (refunded_attempts, WAITING_RECONNECT_MARKER, job_id),
            )

            return {
                "status": "waiting",
                "message": (
                    "Paused — waiting to reconnect. This comment will be made "
                    "automatically once the connection is back."
                ),
                "comment": None,
            }

        if attempts_used < MAX_COMMENT_JOB_ATTEMPTS:
            connection.execute(
                """
                UPDATE comment_queue
                SET status = 'pending',
                    error = ?,
                    processing_started_at = NULL,
                    processed_at = NULL
                WHERE id = ?
                """,
                (error_message, job_id),
            )

            return {
                "status": "retry",
                "message": (
                    f"Agent comment generation failed (attempt "
                    f"{attempts_used}/{MAX_COMMENT_JOB_ATTEMPTS}); requeued for retry."
                ),
                "comment": None,
            }

        connection.execute(
            """
            UPDATE comment_queue
            SET status = 'failed', error = ?, processed_at = ?
            WHERE id = ?
            """,
            (error_message, now_iso(), job_id),
        )

    return {
        "status": "failed",
        "message": error_message,
        "comment": None,
    }


@router.post(
    "/posts/{post_id}/comment-queue/prepare-next",
    response_model=PrepareCommentQueueJobResponse,
)
async def prepare_next_comment_queue_job(post_id: str):
    reset_stale_processing_comment_jobs()

    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not local_bridge_mode_enabled(settings):
        raise HTTPException(
            status_code=400,
            detail="Bridge comment preparation is only available for Local Ollama mode.",
        )

    with get_db_connection() as connection:
        job = connection.execute(
            """
            SELECT
                id,
                post_id,
                agent_id,
                trigger_comment_id,
                replying_to,
                trigger_type,
                attempts
            FROM comment_queue
            WHERE status = 'pending'
            AND post_id = ?
            ORDER BY priority ASC, created_at ASC
            LIMIT 1
            """,
            (post_id,),
        ).fetchone()

        if job is None:
            return PrepareCommentQueueJobResponse(
                status="empty",
                message="No pending comment jobs for this post.",
            )

        connection.execute(
            """
            UPDATE comment_queue
            SET status = 'processing',
                attempts = attempts + 1,
                processing_started_at = ?
            WHERE id = ?
            """,
            (now_iso(), job["id"]),
        )

    # Re-read the job after attempts has been incremented.
    job = get_processing_comment_job(post_id=post_id, job_id=job["id"])

    try:
        prompt, agent, _allowed_reply_targets = build_agent_comment_prompt_for_job(
            job=job,
            settings=settings,
        )
    except Exception as exc:
        return mark_comment_queue_job_failed_or_retry(
            job_id=job["id"],
            error_message=str(exc),
        )

    num_ctx = compute_local_num_ctx(
        prompt=prompt,
        model_context_limit=None,
        max_local_context=settings.max_local_context,
    )

    return PrepareCommentQueueJobResponse(
        status="ready",
        message="Prepared next local bridge comment job.",
        job_id=job["id"],
        post_id=post_id,
        agent_id=agent["id"],
        agent_name=agent["name"],
        agent_username=agent["username"],
        prompt=prompt,
        model_name=settings.model_name,
        ollama_base_url=settings.ollama_base_url,
        options={
            "temperature": 0.8,
            "top_p": 0.9,
            "num_ctx": num_ctx,
        },
    )


@router.post("/posts/{post_id}/comment-queue/complete")
async def complete_comment_queue_job(
    post_id: str,
    request: CompleteCommentQueueJobRequest,
):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not local_bridge_mode_enabled(settings):
        raise HTTPException(
            status_code=400,
            detail="Bridge comment completion is only available for Local Ollama mode.",
        )

    job = get_processing_comment_job(post_id=post_id, job_id=request.job_id)

    with get_db_connection() as connection:
        agent = connection.execute(
            """
            SELECT id, name, username, role_tag, category, personality,
                personality_prompt, gender, disposition
            FROM agents
            WHERE id = ?
            """,
            (job["agent_id"],),
        ).fetchone()

    if agent is None:
        return mark_comment_queue_job_failed_or_retry(
            job_id=request.job_id,
            error_message="Agent not found while completing comment job.",
        )

    allowed_reply_targets = get_allowed_reply_targets_for_post(post_id)

    try:
        validated_replying_to, body = parse_agent_comment_generation(
            raw_response=request.raw_response,
            allowed_reply_targets=allowed_reply_targets,
            agent_username=agent["username"],
        )
    except Exception as exc:
        return mark_comment_queue_job_failed_or_retry(
            job_id=request.job_id,
            error_message=str(exc),
        )

    comment = CommentRecord(
        id=str(uuid4()),
        post_id=post_id,
        author_type="agent",
        author_name=agent["name"],
        author_username=agent["username"],
        agent_id=agent["id"],
        replying_to=validated_replying_to,
        replying_to_comment_id=None,
        mentions=[],
        body=body,
        created_at=now_iso(),
    )

    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO comments (
                id,
                post_id,
                author_type,
                author_name,
                author_username,
                agent_id,
                replying_to,
                replying_to_comment_id,
                mentions,
                body,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                comment.id,
                comment.post_id,
                comment.author_type,
                comment.author_name,
                comment.author_username,
                comment.agent_id,
                comment.replying_to,
                comment.replying_to_comment_id,
                json.dumps(comment.mentions),
                comment.body,
                comment.created_at,
            ),
        )

        connection.execute(
            """
            UPDATE comment_queue
            SET status = 'completed', processed_at = ?
            WHERE id = ?
            """,
            (now_iso(), request.job_id),
        )

    # If this comment replies to another (enabled) agent, queue that agent to
    # respond, mirroring how a user reply/mention triggers an agent.
    create_agent_comment_job_for_agent_reply(comment)

    # Important:
    # In Local Ollama bridge mode, do not call backend-side summary generation here.
    # The hosted backend cannot reach the user's local Ollama. Bridge-powered
    # summary updates can be added later as a separate prepare/generate/complete flow.

    return {
        "status": "completed",
        "comment": comment,
    }


@router.post("/posts/{post_id}/comment-queue/fail")
async def fail_comment_queue_job(
    post_id: str,
    request: FailCommentQueueJobRequest,
):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not local_bridge_mode_enabled(settings):
        raise HTTPException(
            status_code=400,
            detail="Bridge comment failure handling is only available for Local Ollama mode.",
        )

    # Ensure the job belongs to this post.
    get_processing_comment_job(post_id=post_id, job_id=request.job_id)

    error_message = request.error.strip() or "Local bridge comment generation failed."

    return mark_comment_queue_job_failed_or_retry(
        job_id=request.job_id,
        error_message=error_message,
        reason=request.reason,
    )


@router.post("/posts/{post_id}/comment-queue/process-next")
async def process_next_comment_queue_job(post_id: str):
    reset_stale_processing_comment_jobs()

    settings = get_settings()

    slot_acquired = await try_acquire_agent_generation_slot(settings)

    if not slot_acquired:
        return {
            "status": "busy",
            "message": "Maximum parallel agent generations are already running.",
            "comment": None,
        }

    job = None

    try:
        with get_db_connection() as connection:
            job = connection.execute(
                """
                SELECT
                    id,
                    post_id,
                    agent_id,
                    trigger_comment_id,
                    replying_to,
                    trigger_type,
                    attempts
                FROM comment_queue
                WHERE status = 'pending'
                AND post_id = ?
                ORDER BY priority ASC, created_at ASC
                LIMIT 1
                """,
                (post_id,),
            ).fetchone()

            if job is None:
                return {
                    "status": "empty",
                    "message": "No pending comment jobs for this post.",
                    "comment": None,
                }

            connection.execute(
                """
                UPDATE comment_queue
                SET status = 'processing',
                    attempts = attempts + 1,
                    processing_started_at = ?
                WHERE id = ?
                """,
                (now_iso(), job["id"]),
            )

        # Single source of truth for the comment prompt (shared with the local
        # bridge path) so the two can never drift again. This fetches the post,
        # agent, comments, summaries, disposition, grounding, etc. internally.
        prompt, agent, allowed_reply_targets = build_agent_comment_prompt_for_job(
            job=job,
            settings=settings,
        )

        raw_response = await generate_post_with_selected_provider(prompt, settings)

        parsed_response = extract_json_object_from_text(raw_response)

        selected_replying_to = parsed_response.get("replying_to")
        selected_body = parsed_response.get("body")

        validated_replying_to = validate_agent_selected_replying_to(
            selected_replying_to=selected_replying_to,
            allowed_reply_targets=allowed_reply_targets,
            agent_username=agent["username"],
        )

        if isinstance(selected_body, str) and selected_body.strip():
            body = clean_agent_comment_body(
                body=selected_body,
                replying_to=validated_replying_to,
            )
        else:
            # JSON parsing failed (common with reasoning models). Fall back to the
            # raw text, but strip <think> blocks / code fences first so the user
            # never sees the model's chain-of-thought as the comment body.
            body = clean_agent_comment_body(
                body=strip_model_reasoning(raw_response)
                or "I have a thought here, but I need a clearer angle before saying more.",
                replying_to=validated_replying_to,
            )

        if not body:
            body = (
                "I have a thought here, but I need a clearer angle before saying more."
            )

        comment = CommentRecord(
            id=str(uuid4()),
            post_id=job["post_id"],
            author_type="agent",
            author_name=agent["name"],
            author_username=agent["username"],
            agent_id=agent["id"],
            replying_to=validated_replying_to,
            replying_to_comment_id=None,
            mentions=[],
            body=body.strip(),
            created_at=now_iso(),
        )

        with get_db_connection() as connection:
            connection.execute(
                """
                INSERT INTO comments (
                    id,
                    post_id,
                    author_type,
                    author_name,
                    author_username,
                    agent_id,
                    replying_to,
                    replying_to_comment_id,
                    mentions,
                    body,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    comment.id,
                    comment.post_id,
                    comment.author_type,
                    comment.author_name,
                    comment.author_username,
                    comment.agent_id,
                    comment.replying_to,
                    comment.replying_to_comment_id,
                    json.dumps(comment.mentions),
                    comment.body,
                    comment.created_at,
                ),
            )

            connection.execute(
                """
                UPDATE comment_queue
                SET status = 'completed', processed_at = ?
                WHERE id = ?
                """,
                (now_iso(), job["id"]),
            )

        # If this comment replies to another (enabled) agent, queue that agent to
        # respond, mirroring how a user reply/mention triggers an agent.
        create_agent_comment_job_for_agent_reply(comment)

        await update_global_summary_after_comment(
            post_id=comment.post_id,
            new_comment=comment,
        )

        await update_agent_post_state_after_comment(
            post_id=comment.post_id,
            agent=agent,
            new_comment=comment,
        )

        return {
            "status": "completed",
            "comment": comment,
        }

    except Exception as exc:
        reason = None
        if isinstance(exc, HTTPException):
            error_message = str(exc.detail)
            if isinstance(exc.headers, dict):
                reason = exc.headers.get(OSM_ERROR_REASON_HEADER)
        else:
            error_message = str(exc)

        print("COMMENT QUEUE JOB FAILED:", error_message)

        if job is not None and reason_is_connection_issue(reason):
            # Infrastructure failure: refund the claim's attempt and park the job
            # as pending so it resumes once the connection is back, instead of
            # burning the retry budget. (job["attempts"] is the pre-claim value.)
            refunded_attempts = max(0, job["attempts"] or 0)
            with get_db_connection() as connection:
                connection.execute(
                    """
                    UPDATE comment_queue
                    SET status = 'pending',
                        attempts = ?,
                        error = ?,
                        processing_started_at = NULL,
                        processed_at = NULL
                    WHERE id = ?
                    """,
                    (refunded_attempts, WAITING_RECONNECT_MARKER, job["id"]),
                )

            return {
                "status": "waiting",
                "message": (
                    "Paused — waiting to reconnect. This comment will be made "
                    "automatically once the connection is back."
                ),
                "comment": None,
            }

        if job is not None:
            # attempts was already incremented when the job moved to 'processing',
            # so this reflects the number of tries used so far.
            attempts_used = (job["attempts"] or 0) + 1

            with get_db_connection() as connection:
                if attempts_used < MAX_COMMENT_JOB_ATTEMPTS:
                    # Transient failure (e.g. a slow local model timed out). Put the
                    # job back in the queue so another pass can retry it instead of
                    # silently dropping the comment.
                    connection.execute(
                        """
                        UPDATE comment_queue
                        SET status = 'pending',
                            error = ?,
                            processing_started_at = NULL,
                            processed_at = NULL
                        WHERE id = ?
                        """,
                        (error_message, job["id"]),
                    )

                    return {
                        "status": "retry",
                        "message": (
                            f"Agent comment generation failed (attempt "
                            f"{attempts_used}/{MAX_COMMENT_JOB_ATTEMPTS}); requeued for retry."
                        ),
                        "comment": None,
                    }

                connection.execute(
                    """
                    UPDATE comment_queue
                    SET status = 'failed', error = ?, processed_at = ?
                    WHERE id = ?
                    """,
                    (error_message, now_iso(), job["id"]),
                )

        return {
            "status": "failed",
            "message": error_message,
            "comment": None,
        }

    finally:
        await release_agent_generation_slot()


@router.post(
    "/posts/{post_id}/memory/global-summary/prepare",
    response_model=MemoryPrepareResponse,
)
async def prepare_global_summary_memory_update(
    post_id: str,
    request: MemoryPrepareRequest,
):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not local_bridge_mode_enabled(settings):
        raise HTTPException(
            status_code=400,
            detail="Bridge-powered memory updates are only available for Local Ollama mode.",
        )

    comment = get_comment_row_for_memory(
        post_id=post_id,
        comment_id=request.comment_id,
    )

    prompt = build_global_summary_prompt_for_comment(
        post_id=post_id,
        new_comment=comment,
    )

    num_ctx = compute_local_num_ctx(
        prompt=prompt,
        model_context_limit=None,
        max_local_context=settings.max_local_context,
    )

    return MemoryPrepareResponse(
        status="ready",
        message="Prepared global summary update.",
        comment_id=request.comment_id,
        prompt=prompt,
        model_name=settings.model_name,
        ollama_base_url=settings.ollama_base_url,
        options={
            "temperature": 0.4,
            "top_p": 0.9,
            "num_ctx": num_ctx,
        },
    )


@router.post("/posts/{post_id}/memory/global-summary/complete")
async def complete_global_summary_memory_update(
    post_id: str,
    request: MemoryCompleteRequest,
):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not local_bridge_mode_enabled(settings):
        raise HTTPException(
            status_code=400,
            detail="Bridge-powered memory updates are only available for Local Ollama mode.",
        )

    # Validate that the comment belongs to this post.
    get_comment_row_for_memory(
        post_id=post_id,
        comment_id=request.comment_id,
    )

    return save_global_summary_from_generated_text(
        post_id=post_id,
        raw_response=request.raw_response,
    )


@router.post(
    "/posts/{post_id}/memory/agent-state/prepare",
    response_model=MemoryPrepareResponse,
)
async def prepare_agent_state_memory_update(
    post_id: str,
    request: MemoryPrepareRequest,
):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not local_bridge_mode_enabled(settings):
        raise HTTPException(
            status_code=400,
            detail="Bridge-powered memory updates are only available for Local Ollama mode.",
        )

    comment = get_comment_row_for_memory(
        post_id=post_id,
        comment_id=request.comment_id,
    )

    prompt, agent = build_agent_state_prompt_for_comment(
        post_id=post_id,
        new_comment=comment,
        settings=settings,
    )

    if prompt is None or agent is None:
        return MemoryPrepareResponse(
            status="skipped",
            message="Agent memory update is only needed for agent comments.",
            comment_id=request.comment_id,
        )

    num_ctx = compute_local_num_ctx(
        prompt=prompt,
        model_context_limit=None,
        max_local_context=settings.max_local_context,
    )

    return MemoryPrepareResponse(
        status="ready",
        message="Prepared agent memory update.",
        comment_id=request.comment_id,
        prompt=prompt,
        model_name=settings.model_name,
        ollama_base_url=settings.ollama_base_url,
        options={
            "temperature": 0.4,
            "top_p": 0.9,
            "num_ctx": num_ctx,
        },
    )


@router.post("/posts/{post_id}/memory/agent-state/complete")
async def complete_agent_state_memory_update(
    post_id: str,
    request: MemoryCompleteRequest,
):
    settings = get_settings()
    validate_provider_mode_settings(settings)

    if not local_bridge_mode_enabled(settings):
        raise HTTPException(
            status_code=400,
            detail="Bridge-powered memory updates are only available for Local Ollama mode.",
        )

    comment = get_comment_row_for_memory(
        post_id=post_id,
        comment_id=request.comment_id,
    )

    if comment["author_type"] != "agent" or not comment["agent_id"]:
        return {
            "status": "skipped",
            "message": "Agent memory update is only needed for agent comments.",
        }

    with get_db_connection() as connection:
        agent = connection.execute(
            """
            SELECT id, name, username, role_tag, personality, gender, disposition
            FROM agents
            WHERE id = ?
            """,
            (comment["agent_id"],),
        ).fetchone()

    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found.")

    return save_agent_state_from_generated_text(
        post_id=post_id,
        agent=agent,
        raw_response=request.raw_response,
        settings=settings,
    )


# End of osm_api.py
