from __future__ import annotations

import json
import os
import threading
from typing import Any, Dict

QUOTA_FILE = os.getenv("FAUST_DEMO_QUOTA_FILE", "demo_quotas.json")
_LOCK = threading.Lock()


DEFAULT_QUOTA = {
    "messages_limit": 30,
    "messages_used": 0,
    "verifier_credits_limit": 20,
    "verifier_credits_used": 0,
    "url_checks_limit": 5,
    "url_checks_used": 0,
    "contact_checks_limit": 5,
    "contact_checks_used": 0,
    "active": True,
}


def _load_all() -> Dict[str, Dict[str, Any]]:
    if not os.path.exists(QUOTA_FILE):
        return {}

    with open(QUOTA_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    return data if isinstance(data, dict) else {}


def _save_all(data: Dict[str, Dict[str, Any]]) -> None:
    with open(QUOTA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def get_or_create_quota(username: str) -> Dict[str, Any]:
    username = username.strip()

    with _LOCK:
        data = _load_all()

        if username not in data:
            data[username] = dict(DEFAULT_QUOTA)
            _save_all(data)

        quota = dict(DEFAULT_QUOTA)
        quota.update(data[username])
        return quota


def update_quota(username: str, usage: Dict[str, Any]) -> Dict[str, Any]:
    username = username.strip()

    with _LOCK:
        data = _load_all()

        quota = dict(DEFAULT_QUOTA)
        quota.update(data.get(username, {}))

        quota["messages_used"] = int(usage.get("messages_used", quota["messages_used"]))
        quota["verifier_credits_used"] = int(
            usage.get("verifier_credits_used", quota["verifier_credits_used"])
        )
        quota["url_checks_used"] = int(
            usage.get("url_checks_used", quota["url_checks_used"])
        )
        quota["contact_checks_used"] = int(
            usage.get("contact_checks_used", quota["contact_checks_used"])
        )

        data[username] = quota
        _save_all(data)

        return quota


def build_usage_from_quota(quota: Dict[str, Any]) -> Dict[str, int]:
    return {
        "messages_used": int(quota.get("messages_used", 0)),
        "messages_limit": int(quota.get("messages_limit", 30)),
        "verifier_credits_used": int(quota.get("verifier_credits_used", 0)),
        "verifier_credits_limit": int(quota.get("verifier_credits_limit", 20)),
        "url_checks_used": int(quota.get("url_checks_used", 0)),
        "url_checks_limit": int(quota.get("url_checks_limit", 5)),
        "contact_checks_used": int(quota.get("contact_checks_used", 0)),
        "contact_checks_limit": int(quota.get("contact_checks_limit", 5)),
    }