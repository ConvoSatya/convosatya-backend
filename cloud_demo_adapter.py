from __future__ import annotations

import copy
from typing import Any, Dict, Optional

from orchestrator import ConversationOrchestrator

DEFAULT_USAGE = {
    "messages_used": 0,
    "messages_limit": 30,
    "verifier_credits_used": 0,
    "verifier_credits_limit": 20,
    "url_checks_used": 0,
    "url_checks_limit": 5,
    "contact_checks_used": 0,
    "contact_checks_limit": 5,
}


def build_default_usage() -> Dict[str, int]:
    return copy.deepcopy(DEFAULT_USAGE)


def restore_state_from_json(
    raw_state: Optional[Dict[str, Any]],
    orchestrator: ConversationOrchestrator,
) -> Dict[str, Any]:
    """
    Browser/localStorage state comes as JSON.
    This restores the pieces that the Python orchestrator expects.
    """
    if not raw_state:
        return orchestrator.create_initial_state()

    state = copy.deepcopy(raw_state)

    if "verified_artifacts" not in state or not isinstance(
        state["verified_artifacts"], dict
    ):
        state["verified_artifacts"] = {
            "urls": [],
            "phone_numbers": [],
            "emails": [],
        }

    verified = state["verified_artifacts"]

    state["verified_artifacts"] = {
        "urls": set(verified.get("urls", []) or []),
        "phone_numbers": set(verified.get("phone_numbers", []) or []),
        "emails": set(verified.get("emails", []) or []),
    }

    if "messages" not in state:
        state["messages"] = []

    if "investigator_state" not in state:
        state["investigator_state"] = {
            "summary": None,
            "last_investigated_count": 0,
            "investigation_runs": 0,
        }

    if "artifact_events" not in state:
        state["artifact_events"] = []

    if "verification_history" not in state:
        state["verification_history"] = []

    if "single_message_detection_history" not in state:
        state["single_message_detection_history"] = []

    if "conversation_detection_history" not in state:
        state["conversation_detection_history"] = []

    if "conversation_detection_result" not in state:
        state["conversation_detection_result"] = None

    if "conversation_user_friendly_output" not in state:
        state["conversation_user_friendly_output"] = None

    if "selected_language" not in state:
        state["selected_language"] = "English"

    return state


def make_json_safe(obj: Any) -> Any:
    """
    Converts Python-only objects like sets into JSON-safe structures.
    """
    if isinstance(obj, set):
        return sorted(list(obj))

    if isinstance(obj, dict):
        return {k: make_json_safe(v) for k, v in obj.items()}

    if isinstance(obj, list):
        return [make_json_safe(v) for v in obj]

    return obj


def build_progress(state: Dict[str, Any]) -> Dict[str, Any]:
    messages = state.get("messages", []) or []
    latest_turn = len(messages)

    artifact_events = state.get("artifact_events", []) or []
    message_pipeline_analyzed_turn = len(artifact_events)

    investigator_state = state.get("investigator_state", {}) or {}
    conversation_analyzed_turn = int(
        investigator_state.get("last_investigated_count", 0) or 0
    )

    fully_analyzed_turn = min(
        message_pipeline_analyzed_turn,
        conversation_analyzed_turn,
    )

    pending_turns = list(range(fully_analyzed_turn + 1, latest_turn + 1))

    if latest_turn == 0:
        status = "empty"
    elif fully_analyzed_turn >= latest_turn:
        status = "up_to_date"
    elif message_pipeline_analyzed_turn < latest_turn:
        status = "message_analysis_pending"
    elif conversation_analyzed_turn < latest_turn:
        status = "conversation_analysis_pending"
    else:
        status = "analyzing"

    return {
        "latest_turn": latest_turn,
        "message_pipeline_analyzed_turn": message_pipeline_analyzed_turn,
        "conversation_analyzed_turn": conversation_analyzed_turn,
        "fully_analyzed_turn": fully_analyzed_turn,
        "pending_turns": pending_turns,
        "analysis_status": status,
    }


def build_latest_alert(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Mirrors the Streamlit alert behavior, but returns JSON for the frontend.
    """
    conversation_result = state.get("conversation_detection_result") or {}
    conversation_advice = str(
        state.get("conversation_user_friendly_output") or ""
    ).strip()

    if conversation_result.get("is_scam", False) and conversation_advice:
        return {
            "source": "Conversation-level detection",
            "message": conversation_advice,
            "severity": "warning",
        }

    history = state.get("single_message_detection_history", []) or []
    if history:
        latest = history[-1]
        detection_result = latest.get("detection_result", {}) or {}
        advice = str(latest.get("user_friendly_output") or "").strip()

        if detection_result.get("category", False) and advice:
            return {
                "source": f"Message-level detection · Turn {latest.get('turn', '?')}",
                "message": advice,
                "severity": "warning",
            }

    return None


def normalize_usage(raw_usage: Optional[Dict[str, Any]]) -> Dict[str, int]:
    usage = build_default_usage()

    if isinstance(raw_usage, dict):
        for key in usage:
            if key in raw_usage:
                try:
                    usage[key] = int(raw_usage[key])
                except Exception:
                    pass

    return usage


def enforce_message_limit(usage: Dict[str, int]) -> Optional[Dict[str, Any]]:
    if usage["messages_used"] >= usage["messages_limit"]:
        return {
            "allowed": False,
            "reason": "message_limit_reached",
            "message": "Demo message limit reached for this conversation.",
        }

    return None


def update_basic_usage(usage: Dict[str, int]) -> Dict[str, int]:
    usage = copy.deepcopy(usage)
    usage["messages_used"] += 1
    return usage


def run_demo_turn(
    message: Dict[str, Any],
    state: Optional[Dict[str, Any]] = None,
    usage: Optional[Dict[str, Any]] = None,
    language: str = "English",
    output_dir: str = "frontend_output",
) -> Dict[str, Any]:
    """
    Main stateless adapter entry point.

    Browser sends:
    - one message
    - previous state
    - previous usage

    API returns:
    - updated state
    - updated usage
    - progress
    - alert
    """
    orchestrator = ConversationOrchestrator()

    usage_obj = normalize_usage(usage)

    blocked = enforce_message_limit(usage_obj)
    if blocked:
        restored_state = restore_state_from_json(state, orchestrator)
        json_state = make_json_safe(restored_state)

        return {
            "ok": False,
            "error": blocked,
            "state": json_state,
            "usage": usage_obj,
            "progress": build_progress(json_state),
            "alert": build_latest_alert(json_state),
        }

    restored_state = restore_state_from_json(state, orchestrator)

    updated_usage = update_basic_usage(usage_obj)

    quota_context = {
        "usage": updated_usage,
    }

    updated_state = orchestrator.process_message(
        message=message,
        state=restored_state,
        output_dir=output_dir,
        language=language,
        quota_context=quota_context,
        verifier_options={
            "enable_redirect_chain": True,
            "enable_brand_search": True,
            "enable_screenshot": False,
            "enable_html_content": True,
            "enable_domain_info": False,
        },
    )

    updated_usage = quota_context["usage"]
    json_state = make_json_safe(updated_state)

    return {
        "ok": True,
        "state": json_state,
        "usage": updated_usage,
        "progress": build_progress(json_state),
        "alert": build_latest_alert(json_state),
    }