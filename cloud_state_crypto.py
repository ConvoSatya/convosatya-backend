from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet, InvalidToken

ENV_KEY_NAME = "FAUST_STATE_ENCRYPTION_KEY"


def _get_fernet() -> Fernet:
    key = os.getenv(ENV_KEY_NAME)

    if not key:
        raise RuntimeError(
            f"Missing {ENV_KEY_NAME}. Generate one with: "
            'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
        )

    return Fernet(key.encode("utf-8"))


def encrypt_state(state: Dict[str, Any]) -> str:
    """
    Encrypt JSON-safe orchestrator state into a browser-storable token.
    The browser can store this token but cannot read the real state.
    """
    fernet = _get_fernet()

    payload = json.dumps(
        state,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    return fernet.encrypt(payload).decode("utf-8")


def decrypt_state(token: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Decrypt browser-provided encrypted state token.
    If token is missing, caller should create a fresh orchestrator state.
    """
    if not token:
        return None

    fernet = _get_fernet()

    try:
        payload = fernet.decrypt(token.encode("utf-8"))
        state = json.loads(payload.decode("utf-8"))

        if not isinstance(state, dict):
            raise ValueError("Decrypted state is not a JSON object.")

        return state

    except InvalidToken:
        raise ValueError("Invalid or corrupted encrypted_state_token.")