from __future__ import annotations

import os
import re
import secrets
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import base64
import json

import psycopg
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


def _require_database_url() -> str:
    if not DATABASE_URL:
        raise RuntimeError("Missing DATABASE_URL environment variable.")
    return DATABASE_URL


def get_connection():
    return psycopg.connect(_require_database_url())


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return check_password_hash(password_hash, password)
    except Exception:
        return False


def init_cloud_db_schema() -> None:
    """Create the base FAUST cloud tables before column migrations run.

    This must run before init_global_auth_columns(), because that function
    alters demo_accounts and assumes the table already exists.
    """

    sql = """
    CREATE EXTENSION IF NOT EXISTS pgcrypto;
    CREATE EXTENSION IF NOT EXISTS pg_trgm;

    CREATE TABLE IF NOT EXISTS demo_accounts (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        display_name TEXT,
        email TEXT,

        first_name TEXT,
        last_name TEXT,
        date_of_birth DATE,

        active BOOLEAN NOT NULL DEFAULT TRUE,
        faust_access BOOLEAN NOT NULL DEFAULT FALSE,

        messages_limit INTEGER NOT NULL DEFAULT 30,
        messages_used INTEGER NOT NULL DEFAULT 0,

        verifier_credits_limit INTEGER NOT NULL DEFAULT 20,
        verifier_credits_used INTEGER NOT NULL DEFAULT 0,

        url_checks_limit INTEGER NOT NULL DEFAULT 5,
        url_checks_used INTEGER NOT NULL DEFAULT 0,

        contact_checks_limit INTEGER NOT NULL DEFAULT 5,
        contact_checks_used INTEGER NOT NULL DEFAULT 0,

        notes TEXT,

        google_sub TEXT,
        auth_provider TEXT NOT NULL DEFAULT 'password',

        user_id UUID NOT NULL DEFAULT gen_random_uuid(),

        avatar_url TEXT,
        avatar_source TEXT NOT NULL DEFAULT 'none',

        accepted_terms_at TIMESTAMPTZ,
        terms_version TEXT,

        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_demo_accounts_user_id
    ON demo_accounts (user_id);

    CREATE UNIQUE INDEX IF NOT EXISTS idx_demo_accounts_google_sub
    ON demo_accounts (google_sub) WHERE google_sub IS NOT NULL;

    CREATE UNIQUE INDEX IF NOT EXISTS idx_demo_accounts_email_lower
    ON demo_accounts (LOWER(email)) WHERE email IS NOT NULL;
    
    CREATE INDEX IF NOT EXISTS idx_demo_accounts_created_cursor
    ON demo_accounts (created_at DESC, user_id DESC);

    CREATE INDEX IF NOT EXISTS idx_demo_accounts_active_created_cursor
    ON demo_accounts (created_at DESC, user_id DESC)
    WHERE active IS TRUE;

    CREATE INDEX IF NOT EXISTS idx_demo_accounts_inactive_created_cursor
    ON demo_accounts (created_at DESC, user_id DESC)
    WHERE active IS FALSE;

    CREATE INDEX IF NOT EXISTS idx_demo_accounts_faust_created_cursor
    ON demo_accounts (created_at DESC, user_id DESC)
    WHERE faust_access IS TRUE;

    CREATE INDEX IF NOT EXISTS idx_demo_accounts_username_trgm
    ON demo_accounts
    USING GIN (LOWER(username) gin_trgm_ops);

    CREATE INDEX IF NOT EXISTS idx_demo_accounts_email_trgm
    ON demo_accounts
    USING GIN (LOWER(email) gin_trgm_ops)
    WHERE email IS NOT NULL;

    CREATE INDEX IF NOT EXISTS idx_demo_accounts_display_name_trgm
    ON demo_accounts
    USING GIN (
        (LOWER(COALESCE(display_name, ''))) gin_trgm_ops
    );

    CREATE INDEX IF NOT EXISTS idx_demo_accounts_notes_trgm
    ON demo_accounts
    USING GIN (
        (LOWER(COALESCE(notes, ''))) gin_trgm_ops
    );

    CREATE TABLE IF NOT EXISTS demo_usage_events (
        id BIGSERIAL PRIMARY KEY,
        username TEXT NOT NULL REFERENCES demo_accounts(username) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        units INTEGER NOT NULL DEFAULT 1,
        metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_demo_usage_events_username_created_at
    ON demo_usage_events (username, created_at DESC);
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()


def init_global_auth_columns() -> None:
    """Adds global-auth columns to demo_accounts.

    faust_access gates access to the FAUST demo. Defaults to FALSE so newly
    registered global users can use OSM but not FAUST until an admin grants it.
    """

    sql = """
    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS faust_access BOOLEAN NOT NULL DEFAULT FALSE;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS first_name TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS last_name TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS date_of_birth DATE;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS google_sub TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS auth_provider TEXT NOT NULL DEFAULT 'password';

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS user_id UUID NOT NULL DEFAULT gen_random_uuid();

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS avatar_url TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS avatar_source TEXT NOT NULL DEFAULT 'none';

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS accepted_terms_at TIMESTAMPTZ;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS terms_version TEXT;

    ALTER TABLE demo_accounts
    ADD COLUMN IF NOT EXISTS wishlist_faust BOOLEAN NOT NULL DEFAULT FALSE;

    CREATE UNIQUE INDEX IF NOT EXISTS idx_demo_accounts_user_id
    ON demo_accounts (user_id);

    CREATE UNIQUE INDEX IF NOT EXISTS idx_demo_accounts_google_sub
    ON demo_accounts (google_sub) WHERE google_sub IS NOT NULL;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()


def create_demo_account(
    username: str,
    password: str = "",
    *,
    password_hash: Optional[str] = None,
    display_name: Optional[str] = None,
    email: Optional[str] = None,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
    date_of_birth: Optional[str] = None,
    messages_limit: int = 30,
    verifier_credits_limit: int = 20,
    url_checks_limit: int = 5,
    contact_checks_limit: int = 5,
    notes: Optional[str] = None,
    accepted_terms: bool = False,
    wishlist_faust: bool = False,
) -> Dict[str, Any]:
    username = username.strip()

    if not username:
        raise ValueError("username is required")

    if not password and not password_hash:
        raise ValueError("password is required")

    # Allow callers (e.g. the verified-registration flow) to pass an already
    # hashed password so the plaintext is never stored or re-handled.
    password_hash = password_hash or hash_password(password)

    accepted_at = datetime.now(timezone.utc) if accepted_terms else None
    terms_ver = TERMS_VERSION if accepted_terms else None

    dob: Optional[date] = None
    if date_of_birth:
        if isinstance(date_of_birth, date):
            dob = date_of_birth
        else:
            dob = datetime.strptime(str(date_of_birth), "%Y-%m-%d").date()

    sql = """
    INSERT INTO demo_accounts (
        username,
        password_hash,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        messages_limit,
        verifier_credits_limit,
        url_checks_limit,
        contact_checks_limit,
        notes,
        accepted_terms_at,
        terms_version,
        wishlist_faust
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    RETURNING
        username,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    username,
                    password_hash,
                    display_name,
                    email,
                    first_name,
                    last_name,
                    dob,
                    messages_limit,
                    verifier_credits_limit,
                    url_checks_limit,
                    contact_checks_limit,
                    notes,
                    accepted_at,
                    terms_ver,
                    wishlist_faust,
                ),
            )
            row = cur.fetchone()
            conn.commit()

    return _account_row_to_dict(row)


# OSM seeds these default agent handles into every new user's OSM database.
# A global username must not collide with them, otherwise the user's own OSM
# display handle (user_username, defaulted to the global username) would clash
# with one of their starter agents. Keep in sync with the default agents in
# osm_api.py / OSM main.py.
RESERVED_USERNAMES = {
    "john_decker",
    "maya_hart",
    "mark_hunt",
    "sophia_reed",
    "alex_morgan",
}


def is_reserved_username(username: str) -> bool:
    return (username or "").strip().lower() in RESERVED_USERNAMES


USERNAME_ALPHABET = set("abcdefghijklmnopqrstuvwxyz0123456789_")


def normalize_global_username(raw: str) -> str:
    """Canonical global username: lowercase, [a-z0-9_], 3-24 chars.

    Lowercasing makes usernames case-insensitively unique, and restricting to
    [a-z0-9_] keeps them compatible with OSM's handle format (so a user's
    global username transfers cleanly into their OSM display handle)."""
    name = (raw or "").strip().lower()
    if len(name) < 3 or len(name) > 24:
        raise ValueError("username must be between 3 and 24 characters")
    if not all(c in USERNAME_ALPHABET for c in name):
        raise ValueError(
            "username can only contain lowercase letters, numbers, and underscores"
        )
    return name


def username_exists(username: str) -> bool:
    username = (username or "").strip().lower()

    sql = "SELECT 1 FROM demo_accounts WHERE username = %s LIMIT 1;"

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username,))
            return cur.fetchone() is not None


def register_account(
    username: str,
    password: str,
    *,
    display_name: Optional[str] = None,
    email: Optional[str] = None,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
    date_of_birth: Optional[str] = None,
) -> Dict[str, Any]:
    """Public self-service registration.

    Creates a global account with faust_access = FALSE (default). The new user
    can immediately use OSM; FAUST demo access is granted later by an admin.
    """

    username = normalize_global_username(username)

    if not password or len(password) < 8:
        raise ValueError("password must be at least 8 characters")

    if is_reserved_username(username):
        raise ValueError("username is reserved; please choose another")

    if username_exists(username):
        raise ValueError("username already taken")

    return create_demo_account(
        username=username,
        password=password,
        display_name=display_name,
        email=email,
        first_name=first_name,
        last_name=last_name,
        date_of_birth=date_of_birth,
    )


# ---------------------------------------------------------------------
# Email verification (verify-before-create registration)
# ---------------------------------------------------------------------

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Lifetime of a verification code and how many wrong guesses are allowed
# before the pending registration is invalidated. TTL respects the same
# EMAIL_VERIFICATION_TTL_MIN env var the email copy uses.
try:
    CODE_TTL_MINUTES = int(os.getenv("EMAIL_VERIFICATION_TTL_MIN") or "10")
except ValueError:
    CODE_TTL_MINUTES = 10
MAX_CODE_ATTEMPTS = 5


def normalize_email(raw: str) -> str:
    """Lowercase + trim an email and validate its shape.

    Raises ValueError if the address is missing or malformed."""
    email = (raw or "").strip().lower()
    if not email:
        raise ValueError("email is required")
    if len(email) > 254 or not _EMAIL_RE.match(email):
        raise ValueError("please enter a valid email address")
    return email


def email_exists(email: str) -> bool:
    email = (email or "").strip().lower()
    if not email:
        return False
    sql = "SELECT 1 FROM demo_accounts WHERE lower(email) = %s LIMIT 1;"
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (email,))
            return cur.fetchone() is not None


def init_pending_registrations() -> None:
    """Holds not-yet-verified sign-ups until the email code is confirmed.

    The real account is only created in demo_accounts after verification, so
    unverified sign-ups never pollute the accounts table. Rows are short-lived
    (CODE_TTL_MINUTES) and the password is stored already-hashed."""
    sql = """
    CREATE TABLE IF NOT EXISTS pending_registrations (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        username TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        display_name TEXT,
        first_name TEXT,
        last_name TEXT,
        date_of_birth DATE,
        code_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        expires_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        wishlist_faust BOOLEAN NOT NULL DEFAULT FALSE
    );

    ALTER TABLE pending_registrations
    ADD COLUMN IF NOT EXISTS wishlist_faust BOOLEAN NOT NULL DEFAULT FALSE;
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()


def _generate_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _delete_pending_rows(cur, *, email: str, username: str) -> None:
    cur.execute(
        "DELETE FROM pending_registrations WHERE lower(email) = %s OR username = %s;",
        (email, username),
    )


MIN_SIGNUP_AGE = 18
TERMS_VERSION = "2026-06-19"


def assert_min_age(date_of_birth) -> None:
    """Require the account holder to be at least MIN_SIGNUP_AGE years old.
    Raises ValueError (user-facing) if DOB is missing, invalid, or too young."""
    if not date_of_birth:
        raise ValueError("date of birth is required")
    if isinstance(date_of_birth, date):
        dob = date_of_birth
    else:
        try:
            dob = datetime.strptime(str(date_of_birth), "%Y-%m-%d").date()
        except ValueError:
            raise ValueError("please enter a valid date of birth")
    today = date.today()
    if dob > today:
        raise ValueError("please enter a valid date of birth")
    age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    if age < MIN_SIGNUP_AGE:
        raise ValueError(f"you must be at least {MIN_SIGNUP_AGE} to use ConvoSatya")


def create_pending_registration(
    *,
    username: str,
    password: str,
    email: str,
    display_name: Optional[str] = None,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
    date_of_birth: Optional[str] = None,
    accepted_terms: bool = False,
    wishlist_faust: bool = False,
) -> Dict[str, Any]:
    """Validate a sign-up and stage it pending email verification.

    Returns {pending_id, code, email, username}. The caller emails the code.
    Raises ValueError with a user-facing message on any validation failure."""

    username = normalize_global_username(username)

    if is_reserved_username(username):
        raise ValueError("username is reserved; please choose another")
    if username_exists(username):
        raise ValueError("username already taken")

    email = normalize_email(email)
    if email_exists(email):
        raise ValueError("an account with this email already exists")

    if not password or len(password) < 8:
        raise ValueError("password must be at least 8 characters")

    assert_min_age(date_of_birth)

    if not accepted_terms:
        raise ValueError("you must accept the Terms and Privacy Policy")

    dob: Optional[date] = None
    if date_of_birth:
        if isinstance(date_of_birth, date):
            dob = date_of_birth
        else:
            dob = datetime.strptime(str(date_of_birth), "%Y-%m-%d").date()

    code = _generate_code()
    pending_id = uuid.uuid4().hex
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)

    sql = """
    INSERT INTO pending_registrations (
        id, email, username, password_hash, display_name,
        first_name, last_name, date_of_birth, code_hash, attempts, expires_at,
        wishlist_faust
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 0, %s, %s);
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            _delete_pending_rows(cur, email=email, username=username)
            cur.execute(
                sql,
                (
                    pending_id,
                    email,
                    username,
                    hash_password(password),
                    display_name,
                    first_name,
                    last_name,
                    dob,
                    hash_password(code),
                    expires_at,
                    wishlist_faust,
                ),
            )
            conn.commit()

    return {
        "pending_id": pending_id,
        "code": code,
        "email": email,
        "username": username,
    }


def _load_pending(cur, pending_id: str):
    cur.execute(
        """
        SELECT id, email, username, password_hash, display_name,
               first_name, last_name, date_of_birth, code_hash, attempts, expires_at,
               wishlist_faust
        FROM pending_registrations
        WHERE id = %s;
        """,
        (pending_id,),
    )
    return cur.fetchone()


def verify_pending_registration(pending_id: str, code: str) -> Dict[str, Any]:
    """Confirm the emailed code and create the real account.

    On success the pending row is consumed and the new account dict is
    returned. Raises ValueError (user-facing) on bad/expired/exhausted codes."""

    pending_id = (pending_id or "").strip()
    code = (code or "").strip()

    if not pending_id:
        raise ValueError("this verification request was not found; please start again")

    with get_connection() as conn:
        with conn.cursor() as cur:
            row = _load_pending(cur, pending_id)

            if not row:
                raise ValueError(
                    "this verification request was not found; please start again"
                )

            (
                _id,
                email,
                username,
                password_hash,
                display_name,
                first_name,
                last_name,
                date_of_birth,
                code_hash,
                attempts,
                expires_at,
                wishlist_faust,
            ) = row

            now = datetime.now(timezone.utc)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)

            if now > expires_at:
                cur.execute(
                    "DELETE FROM pending_registrations WHERE id = %s;", (pending_id,)
                )
                conn.commit()
                raise ValueError("your code has expired; please request a new one")

            if attempts >= MAX_CODE_ATTEMPTS:
                cur.execute(
                    "DELETE FROM pending_registrations WHERE id = %s;", (pending_id,)
                )
                conn.commit()
                raise ValueError("too many incorrect attempts; please start again")

            if not verify_password(code, code_hash):
                cur.execute(
                    "UPDATE pending_registrations SET attempts = attempts + 1 WHERE id = %s;",
                    (pending_id,),
                )
                conn.commit()
                remaining = MAX_CODE_ATTEMPTS - (attempts + 1)
                if remaining <= 0:
                    raise ValueError("too many incorrect attempts; please start again")
                plural = "attempt" if remaining == 1 else "attempts"
                raise ValueError(f"incorrect code; {remaining} {plural} left")

            # Code is correct. Re-check uniqueness in case someone claimed the
            # username/email during the verification window.
            if username_exists(username):
                cur.execute(
                    "DELETE FROM pending_registrations WHERE id = %s;", (pending_id,)
                )
                conn.commit()
                raise ValueError("username already taken")
            if email_exists(email):
                cur.execute(
                    "DELETE FROM pending_registrations WHERE id = %s;", (pending_id,)
                )
                conn.commit()
                raise ValueError("an account with this email already exists")

            cur.execute(
                "DELETE FROM pending_registrations WHERE id = %s;", (pending_id,)
            )
            conn.commit()

    account = create_demo_account(
        username=username,
        password_hash=password_hash,
        display_name=display_name,
        email=email,
        first_name=first_name,
        last_name=last_name,
        date_of_birth=date_of_birth,
        accepted_terms=True,
        wishlist_faust=bool(wishlist_faust),
    )
    return account


def resend_pending_code(pending_id: str) -> Dict[str, Any]:
    """Issue a fresh code for an existing pending registration.

    Resets the attempt counter and expiry. Returns {code, email, username}."""
    pending_id = (pending_id or "").strip()
    if not pending_id:
        raise ValueError("this verification request was not found; please start again")

    code = _generate_code()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)

    with get_connection() as conn:
        with conn.cursor() as cur:
            row = _load_pending(cur, pending_id)
            if not row:
                raise ValueError(
                    "this verification request was not found; please start again"
                )
            email = row[1]
            username = row[2]
            cur.execute(
                """
                UPDATE pending_registrations
                SET code_hash = %s, attempts = 0, expires_at = %s
                WHERE id = %s;
                """,
                (hash_password(code), expires_at, pending_id),
            )
            conn.commit()

    return {"code": code, "email": email, "username": username}


def authenticate_demo_account(
    identifier: str,
    password: str,
) -> Optional[Dict[str, Any]]:
    """
    Authenticate using either the account username or email address.
    """

    identifier = (identifier or "").strip().lower()

    if not identifier or not password:
        return None

    sql = """
    SELECT
        username,
        password_hash,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source
    FROM demo_accounts
    WHERE username = %s
       OR LOWER(email) = %s
    LIMIT 1;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    identifier,
                    identifier,
                ),
            )
            row = cur.fetchone()

    if not row:
        return None

    account = _account_row_to_dict_with_hash(row)

    if not account.get("active", False):
        return None

    if not verify_password(password, account["password_hash"]):
        return None

    account.pop("password_hash", None)
    return account


def get_demo_account(username: str) -> Optional[Dict[str, Any]]:
    username = username.strip()

    sql = """
    SELECT
        username,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source
    FROM demo_accounts
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username,))
            row = cur.fetchone()

    if not row:
        return None

    return _account_row_to_dict(row)


ADMIN_ACCOUNT_FILTERS = {
    "all",
    "active",
    "inactive",
    "faust",
}

ADMIN_ACCOUNT_PAGE_SIZE_DEFAULT = 25
ADMIN_ACCOUNT_PAGE_SIZE_MAX = 100


def _encode_admin_account_cursor(
    created_at: datetime,
    user_id: uuid.UUID,
) -> str:
    payload = {
        "created_at": created_at.isoformat(),
        "user_id": str(user_id),
    }

    encoded = base64.urlsafe_b64encode(
        json.dumps(
            payload,
            separators=(",", ":"),
        ).encode("utf-8")
    ).decode("ascii")

    return encoded.rstrip("=")


def _decode_admin_account_cursor(
    cursor: str,
) -> tuple[datetime, uuid.UUID]:
    try:
        raw_cursor = (cursor or "").strip()

        if not raw_cursor:
            raise ValueError

        padding = "=" * (-len(raw_cursor) % 4)

        decoded = base64.urlsafe_b64decode(raw_cursor + padding).decode("utf-8")

        payload = json.loads(decoded)

        created_at = datetime.fromisoformat(str(payload["created_at"]))

        user_id = uuid.UUID(str(payload["user_id"]))

        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)

        return created_at, user_id

    except (
        ValueError,
        TypeError,
        KeyError,
        json.JSONDecodeError,
    ) as exc:
        raise ValueError("Invalid account-page cursor.") from exc


def _escape_like_pattern(value: str) -> str:
    """
    Treat %, _ and backslash as literal characters in LIKE searches.
    """

    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_demo_accounts_page(
    *,
    query: str = "",
    account_filter: str = "all",
    limit: int = ADMIN_ACCOUNT_PAGE_SIZE_DEFAULT,
    cursor: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Return one cursor-paginated page of admin account results.
    """

    query = " ".join((query or "").strip().lower().split())

    account_filter = (account_filter or "all").strip().lower()

    if account_filter not in ADMIN_ACCOUNT_FILTERS:
        raise ValueError("Invalid account filter.")

    if query and len(query) < 2:
        raise ValueError("Search must contain at least 2 characters.")

    if len(query) > 100:
        raise ValueError("Search is too long.")

    limit = int(limit)

    if limit < 1:
        limit = 1

    if limit > ADMIN_ACCOUNT_PAGE_SIZE_MAX:
        limit = ADMIN_ACCOUNT_PAGE_SIZE_MAX

    clauses: List[str] = []
    parameters: List[Any] = []

    if query:
        search_pattern = "%" + _escape_like_pattern(query) + "%"

        clauses.append("""
            (
                LOWER(username)
                    LIKE %s ESCAPE '\\'
                OR LOWER(COALESCE(email, ''))
                    LIKE %s ESCAPE '\\'
                OR LOWER(COALESCE(display_name, ''))
                    LIKE %s ESCAPE '\\'
                OR LOWER(COALESCE(notes, ''))
                    LIKE %s ESCAPE '\\'
            )
            """)

        parameters.extend(
            [
                search_pattern,
                search_pattern,
                search_pattern,
                search_pattern,
            ]
        )

    if account_filter == "active":
        clauses.append("active IS TRUE")

    elif account_filter == "inactive":
        clauses.append("active IS FALSE")

    elif account_filter == "faust":
        clauses.append("faust_access IS TRUE")

    if cursor:
        cursor_created_at, cursor_user_id = _decode_admin_account_cursor(cursor)

        clauses.append("""
            (created_at, user_id) < (%s, %s)
            """)

        parameters.extend(
            [
                cursor_created_at,
                cursor_user_id,
            ]
        )

    where_clause = " AND ".join(clauses) if clauses else "TRUE"

    sql = f"""
    SELECT
        username,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source
    FROM demo_accounts
    WHERE {where_clause}
    ORDER BY
        created_at DESC,
        user_id DESC
    LIMIT %s;
    """

    # Retrieve one additional row only to determine whether another page exists.
    parameters.append(limit + 1)

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                tuple(parameters),
            )

            rows = cur.fetchall()

    has_more = len(rows) > limit
    page_rows = rows[:limit]

    next_cursor: Optional[str] = None

    if has_more and page_rows:
        final_row = page_rows[-1]

        next_cursor = _encode_admin_account_cursor(
            final_row[17],  # created_at
            final_row[19],  # user_id
        )

    return {
        "accounts": [_account_row_to_dict(row) for row in page_rows],
        "next_cursor": next_cursor,
        "has_more": has_more,
        "page_size": len(page_rows),
    }


def get_admin_account_stats() -> Dict[str, int]:
    """
    Calculate global dashboard metrics in PostgreSQL rather than from the
    currently loaded browser page.
    """

    sql = """
    SELECT
        COUNT(*) AS account_count,
        COUNT(*) FILTER (
            WHERE active IS TRUE
        ) AS active_count,
        COUNT(*) FILTER (
            WHERE active IS FALSE
        ) AS inactive_count,
        COUNT(*) FILTER (
            WHERE faust_access IS TRUE
        ) AS faust_access_count,
        COALESCE(
            SUM(messages_used),
            0
        ) AS messages_used,
        COALESCE(
            SUM(verifier_credits_used),
            0
        ) AS verifier_credits_used
    FROM demo_accounts;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            row = cur.fetchone()

    return {
        "account_count": int(row[0] or 0),
        "active_count": int(row[1] or 0),
        "inactive_count": int(row[2] or 0),
        "faust_access_count": int(row[3] or 0),
        "messages_used": int(row[4] or 0),
        "verifier_credits_used": int(row[5] or 0),
    }


def delete_demo_account(username: str) -> bool:
    username = username.strip()

    sql = """
    DELETE FROM demo_accounts
    WHERE username = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username,))
            deleted_count = cur.rowcount
            conn.commit()

    return deleted_count > 0


def build_usage_from_account(account: Dict[str, Any]) -> Dict[str, int]:
    return {
        "messages_used": int(account.get("messages_used", 0)),
        "messages_limit": int(account.get("messages_limit", 30)),
        "verifier_credits_used": int(account.get("verifier_credits_used", 0)),
        "verifier_credits_limit": int(account.get("verifier_credits_limit", 20)),
        "url_checks_used": int(account.get("url_checks_used", 0)),
        "url_checks_limit": int(account.get("url_checks_limit", 5)),
        "contact_checks_used": int(account.get("contact_checks_used", 0)),
        "contact_checks_limit": int(account.get("contact_checks_limit", 5)),
    }


def update_usage_from_result(username: str, usage: Dict[str, Any]) -> Dict[str, Any]:
    username = username.strip()

    sql = """
    UPDATE demo_accounts
    SET
        messages_used = %s,
        verifier_credits_used = %s,
        url_checks_used = %s,
        contact_checks_used = %s,
        updated_at = NOW()
    WHERE username = %s
    RETURNING
        username,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    int(usage.get("messages_used", 0)),
                    int(usage.get("verifier_credits_used", 0)),
                    int(usage.get("url_checks_used", 0)),
                    int(usage.get("contact_checks_used", 0)),
                    username,
                ),
            )
            row = cur.fetchone()
            conn.commit()

    return _account_row_to_dict(row)


def update_account_limits(
    username: str,
    *,
    active: Optional[bool] = None,
    messages_limit: Optional[int] = None,
    verifier_credits_limit: Optional[int] = None,
    url_checks_limit: Optional[int] = None,
    contact_checks_limit: Optional[int] = None,
    notes: Optional[str] = None,
    faust_access: Optional[bool] = None,
) -> Optional[Dict[str, Any]]:
    current = get_demo_account(username)

    if not current:
        return None

    new_active = current["active"] if active is None else active
    new_messages_limit = (
        current["messages_limit"] if messages_limit is None else messages_limit
    )
    new_verifier_credits_limit = (
        current["verifier_credits_limit"]
        if verifier_credits_limit is None
        else verifier_credits_limit
    )
    new_url_checks_limit = (
        current["url_checks_limit"] if url_checks_limit is None else url_checks_limit
    )
    new_contact_checks_limit = (
        current["contact_checks_limit"]
        if contact_checks_limit is None
        else contact_checks_limit
    )
    new_notes = current.get("notes") if notes is None else notes
    new_faust_access = (
        current.get("faust_access", False) if faust_access is None else faust_access
    )

    sql = """
    UPDATE demo_accounts
    SET
        active = %s,
        messages_limit = %s,
        verifier_credits_limit = %s,
        url_checks_limit = %s,
        contact_checks_limit = %s,
        notes = %s,
        faust_access = %s,
        updated_at = NOW()
    WHERE username = %s
    RETURNING
        username,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    new_active,
                    new_messages_limit,
                    new_verifier_credits_limit,
                    new_url_checks_limit,
                    new_contact_checks_limit,
                    new_notes,
                    new_faust_access,
                    username,
                ),
            )
            row = cur.fetchone()
            conn.commit()

    return _account_row_to_dict(row)


def reset_account_usage(username: str) -> Optional[Dict[str, Any]]:
    sql = """
    UPDATE demo_accounts
    SET
        messages_used = 0,
        verifier_credits_used = 0,
        url_checks_used = 0,
        contact_checks_used = 0,
        updated_at = NOW()
    WHERE username = %s
    RETURNING
        username,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (username.strip(),))
            row = cur.fetchone()
            conn.commit()

    if not row:
        return None

    return _account_row_to_dict(row)


def log_usage_event(
    username: str,
    event_type: str,
    *,
    units: int = 1,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    sql = """
    INSERT INTO demo_usage_events (username, event_type, units, metadata)
    VALUES (%s, %s, %s, %s);
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql,
                (
                    username.strip(),
                    event_type,
                    units,
                    psycopg.types.json.Json(metadata or {}),
                ),
            )
            conn.commit()


def _account_row_to_dict(row) -> Dict[str, Any]:
    if row is None:
        return {}

    keys = [
        "username",
        "display_name",
        "email",
        "first_name",
        "last_name",
        "date_of_birth",
        "active",
        "messages_limit",
        "messages_used",
        "verifier_credits_limit",
        "verifier_credits_used",
        "url_checks_limit",
        "url_checks_used",
        "contact_checks_limit",
        "contact_checks_used",
        "notes",
        "faust_access",
        "created_at",
        "updated_at",
        "user_id",
        "avatar_url",
        "avatar_source",
    ]

    output = dict(zip(keys, row))
    if output.get("date_of_birth") is not None:
        output["date_of_birth"] = str(output.get("date_of_birth"))
    output["created_at"] = str(output.get("created_at"))
    output["updated_at"] = str(output.get("updated_at"))
    if output.get("user_id") is not None:
        output["user_id"] = str(output.get("user_id"))
    return output


def _account_row_to_dict_with_hash(row) -> Dict[str, Any]:
    if row is None:
        return {}

    keys = [
        "username",
        "password_hash",
        "display_name",
        "email",
        "first_name",
        "last_name",
        "date_of_birth",
        "active",
        "messages_limit",
        "messages_used",
        "verifier_credits_limit",
        "verifier_credits_used",
        "url_checks_limit",
        "url_checks_used",
        "contact_checks_limit",
        "contact_checks_used",
        "notes",
        "faust_access",
        "created_at",
        "updated_at",
        "user_id",
        "avatar_url",
        "avatar_source",
    ]

    output = dict(zip(keys, row))
    if output.get("date_of_birth") is not None:
        output["date_of_birth"] = str(output.get("date_of_birth"))
    output["created_at"] = str(output.get("created_at"))
    output["updated_at"] = str(output.get("updated_at"))
    if output.get("user_id") is not None:
        output["user_id"] = str(output.get("user_id"))
    return output


def get_user_id(username: str) -> Optional[str]:
    """Stable surrogate id for a user (never changes when username changes)."""
    username = (username or "").strip().lower()
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT user_id FROM demo_accounts WHERE username = %s;", (username,)
            )
            row = cur.fetchone()
    return str(row[0]) if row and row[0] else None


def set_avatar(username: str, *, avatar_url: str, avatar_source: str) -> None:
    username = (username or "").strip().lower()
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE demo_accounts SET avatar_url = %s, avatar_source = %s, "
                "updated_at = NOW() WHERE username = %s;",
                (avatar_url, avatar_source, username),
            )
            conn.commit()


def clear_avatar(username: str) -> None:
    username = (username or "").strip().lower()
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE demo_accounts SET avatar_url = NULL, avatar_source = 'none', "
                "updated_at = NOW() WHERE username = %s;",
                (username,),
            )
            conn.commit()

# ---------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------

try:
    PASSWORD_RESET_TTL_MINUTES = int(os.getenv("PASSWORD_RESET_TTL_MIN") or "10")
except ValueError:
    PASSWORD_RESET_TTL_MINUTES = 10

PASSWORD_RESET_MAX_ATTEMPTS = 5


def init_password_reset_requests() -> None:
    """
    Store short-lived password-reset codes.

    Codes are hashed before storage. A reset request references user_id rather
    than username so changing a username does not invalidate the relationship.
    """

    sql = """
    CREATE TABLE IF NOT EXISTS password_reset_requests (
        id TEXT PRIMARY KEY,
        user_id UUID NOT NULL
            REFERENCES demo_accounts(user_id)
            ON DELETE CASCADE,
        email TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        expires_at TIMESTAMPTZ NOT NULL,
        consumed_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS
        idx_password_reset_user_created
    ON password_reset_requests (user_id, created_at DESC);

    CREATE INDEX IF NOT EXISTS
        idx_password_reset_email_created
    ON password_reset_requests (LOWER(email), created_at DESC);
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()


def create_password_reset_request(
    raw_email: str,
) -> Optional[Dict[str, Any]]:
    """
    Create a reset code for an active account.

    Returns None when no active account exists. The API layer must still return
    the same generic response so account existence is not disclosed.
    """

    email = normalize_email(raw_email)

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, active
                FROM demo_accounts
                WHERE LOWER(email) = %s
                LIMIT 1;
                """,
                (email,),
            )
            account_row = cur.fetchone()

            if not account_row:
                return None

            user_id, active = account_row

            if not active:
                return None

            code = _generate_code()
            request_id = uuid.uuid4().hex
            expires_at = datetime.now(timezone.utc) + timedelta(
                minutes=PASSWORD_RESET_TTL_MINUTES
            )

            # Invalidate earlier unused codes for the same account.
            cur.execute(
                """
                UPDATE password_reset_requests
                SET consumed_at = NOW()
                WHERE user_id = %s
                  AND consumed_at IS NULL;
                """,
                (user_id,),
            )

            cur.execute(
                """
                INSERT INTO password_reset_requests (
                    id,
                    user_id,
                    email,
                    code_hash,
                    attempts,
                    expires_at
                )
                VALUES (%s, %s, %s, %s, 0, %s);
                """,
                (
                    request_id,
                    user_id,
                    email,
                    hash_password(code),
                    expires_at,
                ),
            )

            conn.commit()

    return {
        "request_id": request_id,
        "email": email,
        "code": code,
        "expires_at": expires_at,
    }


def complete_password_reset(
    raw_email: str,
    raw_code: str,
    new_password: str,
) -> None:
    """
    Verify the latest reset code and replace the account password.
    """

    email = normalize_email(raw_email)
    code = (raw_code or "").strip()

    if len(code) != 6 or not code.isdigit():
        raise ValueError("invalid or expired reset code")

    if not new_password or len(new_password) < 8:
        raise ValueError("password must be at least 8 characters")

    now = datetime.now(timezone.utc)

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    id,
                    user_id,
                    code_hash,
                    attempts,
                    expires_at
                FROM password_reset_requests
                WHERE LOWER(email) = %s
                  AND consumed_at IS NULL
                ORDER BY created_at DESC
                LIMIT 1
                FOR UPDATE;
                """,
                (email,),
            )

            row = cur.fetchone()

            if not row:
                raise ValueError("invalid or expired reset code")

            (
                request_id,
                user_id,
                code_hash,
                attempts,
                expires_at,
            ) = row

            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)

            if now > expires_at:
                cur.execute(
                    """
                    UPDATE password_reset_requests
                    SET consumed_at = NOW()
                    WHERE id = %s;
                    """,
                    (request_id,),
                )
                conn.commit()
                raise ValueError("invalid or expired reset code")

            if attempts >= PASSWORD_RESET_MAX_ATTEMPTS:
                cur.execute(
                    """
                    UPDATE password_reset_requests
                    SET consumed_at = NOW()
                    WHERE id = %s;
                    """,
                    (request_id,),
                )
                conn.commit()
                raise ValueError("invalid or expired reset code")

            if not verify_password(code, code_hash):
                new_attempt_count = attempts + 1

                cur.execute(
                    """
                    UPDATE password_reset_requests
                    SET
                        attempts = %s,
                        consumed_at = CASE
                            WHEN %s >= %s THEN NOW()
                            ELSE consumed_at
                        END
                    WHERE id = %s;
                    """,
                    (
                        new_attempt_count,
                        new_attempt_count,
                        PASSWORD_RESET_MAX_ATTEMPTS,
                        request_id,
                    ),
                )

                conn.commit()
                raise ValueError("invalid or expired reset code")

            cur.execute(
                """
                UPDATE demo_accounts
                SET
                    password_hash = %s,
                    auth_provider = CASE
                        WHEN google_sub IS NOT NULL
                            THEN 'password+google'
                        ELSE 'password'
                    END,
                    updated_at = NOW()
                WHERE user_id = %s;
                """,
                (
                    hash_password(new_password),
                    user_id,
                ),
            )

            # Consume every outstanding reset code for this account.
            cur.execute(
                """
                UPDATE password_reset_requests
                SET consumed_at = NOW()
                WHERE user_id = %s
                  AND consumed_at IS NULL;
                """,
                (user_id,),
            )

            conn.commit()


def change_account_password(
    username: str,
    current_password: str,
    new_password: str,
) -> None:
    """
    Change an authenticated account's password.

    The caller must provide the current password. Google-linked accounts retain
    Google login and are marked as supporting both authentication methods.
    """

    username = (username or "").strip().lower()
    current_password = current_password or ""
    new_password = new_password or ""

    if not username:
        raise ValueError("account is required")

    if not current_password:
        raise ValueError("current password is required")

    if len(new_password) < 8:
        raise ValueError("new password must be at least 8 characters")

    if len(new_password) > 256:
        raise ValueError("new password is too long")

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    password_hash,
                    google_sub,
                    active
                FROM demo_accounts
                WHERE username = %s
                LIMIT 1
                FOR UPDATE;
                """,
                (username,),
            )

            row = cur.fetchone()

            if not row:
                raise ValueError("account not found")

            password_hash, google_sub, active = row

            if not active:
                raise ValueError("account is inactive")

            if not verify_password(current_password, password_hash):
                raise PermissionError("Current password is incorrect.")

            if verify_password(new_password, password_hash):
                raise ValueError(
                    "New password must be different from your current password."
                )

            cur.execute(
                """
                UPDATE demo_accounts
                SET
                    password_hash = %s,
                    auth_provider = CASE
                        WHEN google_sub IS NOT NULL
                            THEN 'password+google'
                        ELSE 'password'
                    END,
                    updated_at = NOW()
                WHERE username = %s;
                """,
                (
                    hash_password(new_password),
                    username,
                ),
            )

            # Invalidate any unused password-reset codes after a successful
            # authenticated password change.
            cur.execute(
                """
                UPDATE password_reset_requests
                SET consumed_at = NOW()
                WHERE user_id = (
                    SELECT user_id
                    FROM demo_accounts
                    WHERE username = %s
                )
                  AND consumed_at IS NULL;
                """,
                (username,),
            )

            conn.commit()


# ---------------------------------------------------------------------------
# Google sign-in (identity-only) account helpers
# ---------------------------------------------------------------------------


def get_username_by_google_sub(google_sub: str) -> Optional[str]:
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT username FROM demo_accounts WHERE google_sub = %s;",
                (google_sub,),
            )
            row = cur.fetchone()
    return row[0] if row else None


def get_username_by_email(email: str) -> Optional[str]:
    email = (email or "").strip().lower()

    if not email:
        return None

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT username
                FROM demo_accounts
                WHERE LOWER(email) = %s
                ORDER BY created_at ASC
                LIMIT 1;
                """,
                (email,),
            )

            row = cur.fetchone()

    return row[0] if row else None


def link_google_account(username: str, google_sub: str) -> None:
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE demo_accounts
                SET
                    google_sub = %s,
                    auth_provider = CASE
                        WHEN auth_provider = 'password'
                            THEN 'password+google'
                        WHEN auth_provider = 'password+google'
                            THEN 'password+google'
                        ELSE 'google'
                    END,
                    updated_at = NOW()
                WHERE username = %s;
                """,
                (
                    google_sub,
                    username,
                ),
            )

            conn.commit()


def _username_from_email(email: Optional[str]) -> str:
    local = (email or "").split("@")[0].lower()
    cleaned = "".join(c for c in local if c.isalnum() or c == "_")
    cleaned = cleaned[:24]
    if len(cleaned) < 3:
        cleaned = (cleaned + "user")[:8]
    return cleaned or "user"


def _unique_username(base: str) -> str:
    candidate = base
    counter = 2
    while username_exists(candidate) or is_reserved_username(candidate):
        candidate = f"{base}{counter}"
        counter += 1
    return candidate


def find_or_create_google_account(
    google_sub: str,
    email: Optional[str] = None,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve a global account for a Google identity, creating one if needed.

    Lookup order: by google_sub, then by (verified) email to link an existing
    password account, otherwise create a fresh account with a random unused
    password (the user signs in via Google, never with that password)."""
    google_sub = (google_sub or "").strip()
    if not google_sub:
        raise ValueError("google_sub is required")

    existing = get_username_by_google_sub(google_sub)
    if existing:
        return get_demo_account(existing) or {}

    if email:
        by_email = get_username_by_email(email)
        if by_email:
            link_google_account(by_email, google_sub)
            return get_demo_account(by_email) or {}

    username = _unique_username(_username_from_email(email))
    create_demo_account(
        username=username,
        password=secrets.token_urlsafe(24),
        first_name=first_name,
        last_name=last_name,
        email=email,
    )
    link_google_account(username, google_sub)
    return get_demo_account(username) or {}


def resolve_or_link_google(
    google_sub: str, email: Optional[str] = None
) -> Optional[str]:
    """Return the username for an existing Google identity. Matches by
    google_sub, else links an existing account with the same email. Returns
    None if this is a brand-new Google user (caller should prompt for a
    username)."""
    google_sub = (google_sub or "").strip()
    if not google_sub:
        return None
    existing = get_username_by_google_sub(google_sub)
    if existing:
        return existing
    if email:
        by_email = get_username_by_email(email)
        if by_email:
            link_google_account(by_email, google_sub)
            return by_email
    return None


def suggest_username(email: Optional[str]) -> str:
    """A free username suggestion derived from the email (best-effort)."""
    return _unique_username(_username_from_email(email))


def create_google_account(
    username: str,
    google_sub: str,
    email: Optional[str] = None,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
    date_of_birth: Optional[str] = None,
    accepted_terms: bool = False,
    wishlist_faust: bool = False,
) -> Dict[str, Any]:
    """Create a global account for a verified Google identity with a
    user-chosen username. Raises ValueError on a bad/taken username, or if the
    user is under the minimum age."""
    username = normalize_global_username(username)
    if is_reserved_username(username):
        raise ValueError("username is reserved; please choose another")

    if username_exists(username):
        raise ValueError("username already taken")

    assert_min_age(date_of_birth)

    if not accepted_terms:
        raise ValueError("you must accept the Terms and Privacy Policy")

    create_demo_account(
        username=username,
        password=secrets.token_urlsafe(24),
        first_name=first_name,
        last_name=last_name,
        email=email,
        date_of_birth=date_of_birth,
        accepted_terms=True,
        wishlist_faust=wishlist_faust,
    )
    link_google_account(username, google_sub)
    return get_demo_account(username) or {}


def update_account_profile(
    current_username: str,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
    new_username: Optional[str] = None,
) -> Dict[str, Any]:
    """Self-service profile update: change first/last name and (optionally)
    the global username. Username changes are normalized, reserved-checked and
    uniqueness-checked. Returns the updated account."""
    current_username = (current_username or "").strip().lower()
    account = get_demo_account(current_username)
    if not account:
        raise ValueError("account not found")

    target_username = current_username
    if new_username is not None and str(new_username).strip() != "":
        normalized = normalize_global_username(new_username)
        if normalized != current_username:
            if is_reserved_username(normalized):
                raise ValueError("username is reserved; please choose another")
            if username_exists(normalized):
                raise ValueError("username already taken")
            target_username = normalized

    new_first = account.get("first_name") if first_name is None else first_name
    new_last = account.get("last_name") if last_name is None else last_name

    sql = """
    UPDATE demo_accounts
    SET
        username = %s,
        first_name = %s,
        last_name = %s,
        updated_at = NOW()
    WHERE username = %s
    RETURNING
        username,
        display_name,
        email,
        first_name,
        last_name,
        date_of_birth,
        active,
        messages_limit,
        messages_used,
        verifier_credits_limit,
        verifier_credits_used,
        url_checks_limit,
        url_checks_used,
        contact_checks_limit,
        contact_checks_used,
        notes,
        faust_access,
        created_at,
        updated_at,
        user_id,
        avatar_url,
        avatar_source
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (target_username, new_first, new_last, current_username))
            row = cur.fetchone()
            conn.commit()

    return _account_row_to_dict(row)
