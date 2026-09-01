from __future__ import annotations

import os
from cryptography.fernet import Fernet


def _get_fernet() -> Fernet:
    key = os.getenv("FAUST_DRIVE_TOKEN_KEY", "").strip()

    if not key:
        raise RuntimeError("Missing FAUST_DRIVE_TOKEN_KEY environment variable.")

    return Fernet(key.encode("utf-8"))


def encrypt_drive_secret(value: str | None) -> str | None:
    if not value:
        return None

    return _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_drive_secret(value: str | None) -> str | None:
    if not value:
        return None

    return _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")