"""
OSM data layer on Postgres (shared with the Faust-Cloud account database).

This is the ported storage layer for OSM. The original OSM backend used a
single-user SQLite database; here every user-owned row carries an ``owner``
column (the global account username) so each logged-in user gets a private
OSM feed inside the one deployed Postgres instance.

Design notes
------------
* Reuses the same ``DATABASE_URL`` as ``cloud_db`` (one database, OSM tables
  live alongside ``demo_accounts``). OSM tables are prefixed ``osm_`` to avoid
  any name collision with Faust tables.
* Connections use ``dict_row`` so ``row["col"]`` access works just like the
  SQLite ``sqlite3.Row`` the original code relied on, and psycopg3's
  ``connection.execute(sql, params).fetchall()`` mirrors the old interface.
* IDs stay TEXT (uuid4 strings) and timestamps stay TEXT ISO strings, exactly
  as the original schema, to keep the ported query code unchanged apart from
  ``?`` -> ``%s`` placeholders and owner scoping.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

import psycopg
from psycopg.rows import dict_row

from cloud_db import _require_database_url


def get_osm_connection() -> psycopg.Connection:
    """A psycopg connection with dict rows (drop-in for the old sqlite conn)."""
    return psycopg.connect(_require_database_url(), row_factory=dict_row)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Per-user defaults (seeded the first time a user touches OSM)
# ---------------------------------------------------------------------------

DEFAULT_SETTINGS: Dict[str, str] = {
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
    "ollama_api_key": "",
    "openai_api_key": "",
    "anthropic_api_key": "",
    "google_api_key": "",
    "deepseek_api_key": "",
}

DEFAULT_AGENTS: List[Dict[str, str]] = [
    {
        "id": "agent-john-decker",
        "name": "John Decker",
        "username": "john_decker",
        "role_tag": "Explainer",
        "personality": "Clear, patient, educational, and good at simplifying complex ideas without sounding robotic.",
        "gender": "male",
        "disposition": "neutral",
    },
    {
        "id": "agent-maya-hart",
        "name": "Maya Hart",
        "username": "maya_hart",
        "role_tag": "Critic",
        "personality": "Sharp, honest, skeptical, and focused on finding weak points, risks, and assumptions.",
        "gender": "female",
        "disposition": "skeptical",
    },
    {
        "id": "agent-mark-hunt",
        "name": "Mark Hunt",
        "username": "mark_hunt",
        "role_tag": "Strategist",
        "personality": "Practical, structured, goal-oriented, and focused on turning ideas into next steps.",
        "gender": "male",
        "disposition": "neutral",
    },
    {
        "id": "agent-sophia-reed",
        "name": "Sophia Reed",
        "username": "sophia_reed",
        "role_tag": "Connector",
        "personality": "Thoughtful, curious, and good at connecting one idea to another across documents and themes.",
        "gender": "female",
        "disposition": "neutral",
    },
    {
        "id": "agent-alex-morgan",
        "name": "Alex Morgan",
        "username": "alex_morgan",
        "role_tag": "Challenger",
        "personality": "Direct, independent, and good at asking uncomfortable but useful questions.",
        "gender": "neutral",
        "disposition": "skeptical",
    },
]


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

# Per-user-owned tables carry an ``owner`` column. Child tables (comments,
# queue, state, chunks, evidence) are scoped transitively through their parent
# post/document, which is itself owner-scoped, so the API always resolves the
# parent under the caller's owner before touching children.
SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS osm_posts (
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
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
    """,
    "CREATE INDEX IF NOT EXISTS idx_osm_posts_owner ON osm_posts (owner)",
    """
    CREATE TABLE IF NOT EXISTS osm_post_conversation_state (
        post_id TEXT PRIMARY KEY,
        global_summary TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS osm_agent_post_state (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        post_id TEXT NOT NULL,
        emotion TEXT,
        conversation_summary TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        UNIQUE (agent_id, post_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS osm_comments (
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
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_osm_comments_post_id ON osm_comments (post_id)",
    """
    CREATE TABLE IF NOT EXISTS osm_comment_queue (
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
        processed_at TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_osm_comment_queue_post_id ON osm_comment_queue (post_id)",
    """
    CREATE TABLE IF NOT EXISTS osm_documents (
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        filename TEXT NOT NULL,
        file_type TEXT NOT NULL,
        saved_path TEXT NOT NULL DEFAULT '',
        file_bytes BYTEA,
        context_pages TEXT NOT NULL DEFAULT 'all',
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_osm_documents_owner ON osm_documents (owner)",
    """
    CREATE TABLE IF NOT EXISTS osm_agents (
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        name TEXT NOT NULL,
        username TEXT NOT NULL DEFAULT '',
        role_tag TEXT NOT NULL DEFAULT 'General',
        personality TEXT NOT NULL,
        gender TEXT NOT NULL,
        disposition TEXT NOT NULL DEFAULT 'neutral',
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_osm_agents_owner ON osm_agents (owner)",
    """
    CREATE TABLE IF NOT EXISTS osm_settings (
        owner TEXT NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (owner, key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS osm_document_chunks (
        id TEXT PRIMARY KEY,
        document_id TEXT NOT NULL,
        chunk_index INTEGER NOT NULL,
        page INTEGER NOT NULL DEFAULT 0,
        text TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_osm_document_chunks_document_id ON osm_document_chunks (document_id)",
    """
    CREATE TABLE IF NOT EXISTS osm_post_evidence_pack (
        post_id TEXT PRIMARY KEY,
        summary TEXT NOT NULL DEFAULT '',
        source_text TEXT NOT NULL DEFAULT '',
        built_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS osm_document_summaries (
        document_id TEXT PRIMARY KEY,
        summary TEXT NOT NULL DEFAULT '',
        built_at TEXT NOT NULL
    )
    """,
]


def init_osm_schema() -> None:
    """Create all OSM tables/indexes if they do not exist. Safe to call often."""
    with get_osm_connection() as connection:
        with connection.cursor() as cur:
            for statement in SCHEMA_STATEMENTS:
                cur.execute(statement)
        connection.commit()


def ensure_user_seeded(owner: str) -> None:
    """Seed default settings + default agents for a user the first time they
    use OSM. Idempotent (ON CONFLICT DO NOTHING)."""
    owner = (owner or "").strip()
    if not owner:
        return

    with get_osm_connection() as connection:
        with connection.cursor() as cur:
            for key, value in DEFAULT_SETTINGS.items():
                cur.execute(
                    """
                    INSERT INTO osm_settings (owner, key, value)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (owner, key) DO NOTHING
                    """,
                    (owner, key, value),
                )

            for agent in DEFAULT_AGENTS:
                # Default agent ids are namespaced per owner so every user gets
                # their own copy of the starter agents.
                agent_id = f"{owner}:{agent['id']}"
                cur.execute(
                    """
                    INSERT INTO osm_agents (
                        id, owner, name, username, role_tag,
                        personality, gender, disposition, created_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO NOTHING
                    """,
                    (
                        agent_id,
                        owner,
                        agent["name"],
                        agent["username"],
                        agent["role_tag"],
                        agent["personality"],
                        agent["gender"],
                        agent.get("disposition", "neutral"),
                        now_iso(),
                    ),
                )
        connection.commit()


def get_user_settings(owner: str) -> Dict[str, str]:
    """Return the owner's settings as a key->value dict (seeding first)."""
    ensure_user_seeded(owner)
    with get_osm_connection() as connection:
        rows = connection.execute(
            "SELECT key, value FROM osm_settings WHERE owner = %s",
            (owner,),
        ).fetchall()
    return {row["key"]: row["value"] for row in rows}
