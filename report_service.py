from __future__ import annotations

import base64
import copy
import io
import json
import mimetypes
import zipfile
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from report_generator import FaustReportGenerator
from report_pdf_generator import FaustPDFReportGenerator
from cloud_drive_media_service import restore_encrypted_media_from_drive

# ---------------------------------------------------------------------
# Public report API
# ---------------------------------------------------------------------


def generate_report_from_state(
    state: Optional[Dict[str, Any]],
    *,
    user_location: str = "",
    incident_status: str = "",
    additional_details: str = "",
) -> Dict[str, Any]:
    """
    Build the structured report object from orchestrator state.

    This function does not build files. It only prepares report data.
    """

    safe_state = state or {}

    generator = FaustReportGenerator()

    report = generator.generate(
        state=safe_state,
        user_location=user_location,
        incident_status=incident_status,
        additional_details=additional_details,
    )

    if not isinstance(report, dict):
        raise ValueError("FaustReportGenerator.generate() must return a dictionary.")

    markers = build_report_timeline_markers(safe_state)

    report["timeline_markers"] = markers
    report["scam_first_flagged_turn"] = markers.get("scam_first_flagged_turn")
    report["scam_first_flagged_source"] = markers.get("scam_first_flagged_source")
    report["scam_first_flagged_reason"] = markers.get("scam_first_flagged_reason")

    report["possible_victimization_turn"] = markers.get("possible_victimization_turn")
    report["victimization_status"] = markers.get("victimization_status")
    report["money_lost"] = markers.get("money_lost")
    report["money_lost_amounts"] = markers.get("money_lost_amounts", [])
    report["payment_methods"] = markers.get("payment_methods", [])

    return report

def merge_edited_report(
    *,
    base_report: Dict[str, Any],
    edited_report: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Merge user-edited report fields into the generated base report.

    Only user-facing report fields are editable.
    Internal timeline/media fields stay protected.
    """

    merged = copy.deepcopy(base_report)

    allowed_scalar_fields = [
        "user_location",
        "incident_status",
        "scam_status",
        "scam_type",
        "incident_summary",
        "scam_first_flagged_reason",
        "victimization_status",
        "money_lost",
    ]

    allowed_list_fields = [
        "recovery_checklist",
        "money_lost_amounts",
        "payment_methods",
    ]

    allowed_dict_fields = [
        "extracted_evidence",
    ]

    for field in allowed_scalar_fields:
        if field in edited_report:
            merged[field] = edited_report.get(field)

    for field in allowed_list_fields:
        if field in edited_report and isinstance(edited_report.get(field), list):
            merged[field] = edited_report.get(field)

    for field in allowed_dict_fields:
        if field in edited_report and isinstance(edited_report.get(field), dict):
            base_value = merged.get(field, {})
            edited_value = edited_report.get(field, {})

            if isinstance(base_value, dict):
                updated_value = copy.deepcopy(base_value)
                updated_value.update(edited_value)
                merged[field] = updated_value
            else:
                merged[field] = edited_value

    protected_fields = [
        "generated_at",
        "timeline_markers",
        "scam_first_flagged_turn",
        "scam_first_flagged_source",
        "possible_victimization_turn",
        "source_counts",
    ]

    for field in protected_fields:
        if field in base_report:
            merged[field] = base_report[field]

    extracted = merged.get("extracted_evidence", {}) or {}

    if isinstance(extracted, dict):
        if "money_lost" in merged:
            extracted["money_lost"] = merged.get("money_lost")

        if "money_lost_amounts" in merged:
            extracted["money_lost_amounts"] = merged.get("money_lost_amounts", [])

        if "payment_methods" in merged:
            extracted["payment_methods"] = merged.get("payment_methods", [])

        merged["extracted_evidence"] = extracted

    return merged

def generate_report_package_from_state(
    state: Optional[Dict[str, Any]],
    *,
    user_location: str = "",
    incident_status: str = "",
    additional_details: str = "",
    demo_user_id: Optional[str] = None,
    edited_report: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], bytes, str]:
    """
    Build structured report and return PDF ZIP package.

    Important separation:
    - edited_report controls the report/PDF text after user edits.
    - state still controls the conversation timeline and Drive media restoration.

    ZIP contents:
    - faust_incident_summary.pdf
    - faust_conversation_timeline.pdf
    - report_metadata.json
    - evidence_media/* when image/video evidence can be restored from Drive
    """

    safe_state = state or {}

    base_report = generate_report_from_state(
        safe_state,
        user_location=user_location,
        incident_status=incident_status,
        additional_details=additional_details,
    )

    if edited_report and isinstance(edited_report, dict):
        report = merge_edited_report(
            base_report=base_report,
            edited_report=edited_report,
        )
    else:
        report = base_report

    zip_bytes = build_report_package_zip_bytes(
        report,
        state=safe_state,
        demo_user_id=demo_user_id,
    )

    zip_filename = make_report_zip_filename(report)

    return report, zip_bytes, zip_filename


# ---------------------------------------------------------------------
# Timeline marker extraction
# ---------------------------------------------------------------------


def build_report_timeline_markers(
    state: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Report markers:

    1. scam_first_flagged_turn:
       Earliest turn where either:
       - SMD detection_result.category == True
       - CSD result.is_scam == True

    2. possible_victimization_turn:
       Earliest investigator checkpoint where scam_status == "victim"
    """

    safe_state = state or {}

    smd_marker = _find_first_smd_flag(safe_state)
    csd_marker = _find_first_csd_flag(safe_state)
    first_flag = _choose_earliest_flag([smd_marker, csd_marker])

    victim_marker = _find_first_victimization_marker(safe_state)

    latest_investigator_summary = (
        safe_state.get("investigator_state", {}).get("summary", {}) or {}
    )

    return {
        "scam_first_flagged_turn": first_flag.get("turn") if first_flag else None,
        "scam_first_flagged_source": first_flag.get("source") if first_flag else None,
        "scam_first_flagged_reason": first_flag.get("reason") if first_flag else "",
        "message_level_flagged_turn": smd_marker.get("turn") if smd_marker else None,
        "conversation_level_flagged_turn": (
            csd_marker.get("turn") if csd_marker else None
        ),
        "possible_victimization_turn": (
            victim_marker.get("turn") if victim_marker else None
        ),
        "victimization_status": (
            victim_marker.get("status")
            if victim_marker
            else str(
                latest_investigator_summary.get("scam_status", "unclear") or "unclear"
            )
        ),
        "money_lost": _as_bool(
            victim_marker.get("money_lost")
            if victim_marker
            else latest_investigator_summary.get("money_lost", False)
        ),
        "money_lost_amounts": _as_clean_string_list(
            victim_marker.get("money_lost_amounts")
            if victim_marker
            else latest_investigator_summary.get("money_lost_amounts", [])
        ),
        "payment_methods": _as_clean_string_list(
            victim_marker.get("payment_methods")
            if victim_marker
            else latest_investigator_summary.get("payment_methods", [])
        ),
    }


def _find_first_smd_flag(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    history = state.get("single_message_detection_history", []) or []
    candidates: List[Dict[str, Any]] = []

    for item in history:
        if not isinstance(item, dict):
            continue

        detection_result = item.get("detection_result", {}) or {}

        if not isinstance(detection_result, dict):
            continue

        if not _as_bool(detection_result.get("category", False)):
            continue

        turn = _safe_int(item.get("turn"))

        if turn is None:
            continue

        reason = (
            detection_result.get("brief_reason")
            or detection_result.get("rationales")
            or detection_result.get("advice")
            or "Message-level detector flagged this turn."
        )

        candidates.append(
            {
                "turn": turn,
                "source": "Message-level detector",
                "source_key": "SMD",
                "reason": _compact_text(reason),
            }
        )

    return _earliest_by_turn(candidates)


def _find_first_csd_flag(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    history = state.get("conversation_detection_history", []) or []
    candidates: List[Dict[str, Any]] = []

    for item in history:
        if not isinstance(item, dict):
            continue

        result = item.get("result", {}) or {}

        if not isinstance(result, dict):
            continue

        if not _as_bool(result.get("is_scam", False)):
            continue

        turn = _safe_int(item.get("message_count"))

        if turn is None:
            continue

        reason = (
            result.get("reasoning")
            or result.get("recommended_action")
            or "Conversation-level detector flagged the conversation."
        )

        candidates.append(
            {
                "turn": turn,
                "source": "Conversation-level detector",
                "source_key": "CSD",
                "reason": _compact_text(reason),
                "scam_type": result.get("scam_type", "unknown"),
            }
        )

    return _earliest_by_turn(candidates)


def _find_first_victimization_marker(
    state: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    history = state.get("investigation_history", []) or []
    candidates: List[Dict[str, Any]] = []

    for item in history:
        if not isinstance(item, dict):
            continue

        summary = item.get("summary", {}) or {}

        if not isinstance(summary, dict):
            continue

        scam_status = str(summary.get("scam_status", "unclear") or "unclear").lower()

        if scam_status != "victim":
            continue

        turn = _safe_int(item.get("message_count"))

        if turn is None:
            continue

        candidates.append(
            {
                "turn": turn,
                "status": scam_status,
                "money_lost": _as_bool(summary.get("money_lost", False)),
                "money_lost_amounts": _as_clean_string_list(
                    summary.get("money_lost_amounts", [])
                ),
                "payment_methods": _as_clean_string_list(
                    summary.get("payment_methods", [])
                ),
            }
        )

    first = _earliest_by_turn(candidates)

    if first:
        return first

    investigator_state = state.get("investigator_state", {}) or {}
    summary = investigator_state.get("summary", {}) or {}

    if not isinstance(summary, dict):
        return None

    scam_status = str(summary.get("scam_status", "unclear") or "unclear").lower()

    if scam_status != "victim":
        return None

    turn = _safe_int(
        investigator_state.get(
            "last_investigated_count",
            len(state.get("messages", []) or []),
        )
    )

    if turn is None:
        return None

    return {
        "turn": turn,
        "status": scam_status,
        "money_lost": _as_bool(summary.get("money_lost", False)),
        "money_lost_amounts": _as_clean_string_list(
            summary.get("money_lost_amounts", [])
        ),
        "payment_methods": _as_clean_string_list(summary.get("payment_methods", [])),
    }


def _choose_earliest_flag(
    markers: List[Optional[Dict[str, Any]]],
) -> Optional[Dict[str, Any]]:
    valid = [marker for marker in markers if isinstance(marker, dict)]
    return _earliest_by_turn(valid)


def _earliest_by_turn(items: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    valid = []

    for item in items or []:
        turn = _safe_int(item.get("turn"))

        if turn is None:
            continue

        copied = dict(item)
        copied["turn"] = turn
        valid.append(copied)

    if not valid:
        return None

    return sorted(valid, key=lambda item: item["turn"])[0]


def _safe_int(value: Any) -> Optional[int]:
    """
    Convert a turn/message-count value to an integer.
    Returns None for missing or invalid values.
    """

    if value is None or isinstance(value, bool):
        return None

    if isinstance(value, int):
        return value

    if isinstance(value, float):
        return int(value) if value.is_integer() else None

    text = str(value).strip()

    if not text:
        return None

    try:
        parsed = float(text)

        if not parsed.is_integer():
            return None

        return int(parsed)
    except (TypeError, ValueError):
        return None


def _as_bool(value: Any) -> bool:
    """
    Normalize booleans returned by detectors and restored state.
    """

    if isinstance(value, bool):
        return value

    if value is None:
        return False

    if isinstance(value, (int, float)):
        return value != 0

    normalized = str(value).strip().lower()

    return normalized in {
        "true",
        "1",
        "yes",
        "y",
        "on",
    }


def _as_clean_string_list(value: Any) -> List[str]:
    """
    Convert detector values into a clean, deduplicated list of strings.
    """

    if value is None:
        return []

    if isinstance(value, str):
        cleaned = value.strip()

        if cleaned.lower() in {
            "",
            "non",
            "none",
            "null",
            "n/a",
            "na",
        }:
            return []

        values = [cleaned]

    elif isinstance(value, (list, tuple, set)):
        values = [
            str(item).strip()
            for item in value
            if item is not None and str(item).strip()
        ]

    else:
        cleaned = str(value).strip()

        if not cleaned:
            return []

        values = [cleaned]

    output: List[str] = []
    seen = set()

    for item in values:
        key = item.casefold()

        if key in seen:
            continue

        seen.add(key)
        output.append(item)

    return output


def _compact_text(value: Any, max_chars: int = 450) -> str:
    """
    Normalize detector reasoning for report timeline markers.
    """

    text = " ".join(str(value or "").split())

    if not text:
        return ""

    if len(text) <= max_chars:
        return text

    return text[: max_chars - 3].rstrip() + "..."


# ---------------------------------------------------------------------
# Media hydration for report package
# ---------------------------------------------------------------------


def hydrate_media_for_report_package(
    state: Optional[Dict[str, Any]],
    *,
    demo_user_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """
    Restore encrypted image/video evidence from Drive.

    Contract:
    - media message must contain canonical field: drive_media_file_id
    - image:
        - embedded into timeline PDF using media_data_url
        - also included in ZIP under evidence_media/
    - video:
        - included in ZIP under evidence_media/
        - referenced from timeline PDF by package filename
    """

    hydrated_state = copy.deepcopy(state or {})
    media_files: Dict[str, bytes] = {}

    username = (demo_user_id or "").strip()
    if not username:
        return hydrated_state, media_files

    messages = hydrated_state.get("messages", []) or []

    if not isinstance(messages, list):
        return hydrated_state, media_files

    for msg in messages:
        if not isinstance(msg, dict):
            continue

        message_type = str(msg.get("message_type", "text") or "text").strip().lower()
        media_kind = str(msg.get("media_kind", "") or "").strip().lower()

        if message_type != "media" or media_kind not in {"image", "video"}:
            continue

        drive_file_id = str(msg.get("drive_media_file_id", "") or "").strip()

        if not drive_file_id:
            msg["media_restore_error"] = "missing_drive_media_file_id"
            continue

        try:
            restored = restore_encrypted_media_from_drive(
                username,
                drive_file_id=drive_file_id,
            )

            media_data_url = str(restored.get("media_data_url", "") or "").strip()
            mime_type = str(restored.get("mime_type", "") or "").strip()
            original_filename = str(restored.get("original_filename", "") or "").strip()
            restored_caption = str(restored.get("caption", "") or "").strip()

            media_bytes = _media_data_url_to_bytes(media_data_url)
            extension = _guess_media_extension(
                mime_type=mime_type,
                original_filename=original_filename,
                media_kind=media_kind,
            )

            turn = _safe_int(msg.get("turn")) or 0
            package_filename = (
                f"evidence_media/turn_{turn:04d}_{media_kind}.{extension}"
            )

            media_files[package_filename] = media_bytes

            media = msg.get("media", {})
            if not isinstance(media, dict):
                media = {}

            media["restored_for_report"] = True
            media["drive_media_file_id"] = drive_file_id
            media["mime_type"] = mime_type
            media["original_filename"] = original_filename
            media["report_media_filename"] = package_filename

            if restored_caption:
                media["caption"] = restored_caption

            msg["media"] = media
            msg["report_media_filename"] = package_filename

            if media_kind == "image" and media_data_url.startswith("data:image/"):
                msg["media_data_url"] = media_data_url
                media["media_data_url"] = media_data_url

        except Exception as e:
            msg["media_restore_error"] = f"{type(e).__name__}: {e}"

    return hydrated_state, media_files


def _media_data_url_to_bytes(media_data_url: str) -> bytes:
    media_data_url = str(media_data_url or "").strip()

    if not media_data_url.startswith("data:"):
        raise ValueError("media_data_url is not a valid data URL.")

    _, _, encoded = media_data_url.partition(",")

    if not encoded:
        raise ValueError("media_data_url is missing base64 payload.")

    return base64.b64decode(encoded)


def _guess_media_extension(
    *,
    mime_type: str,
    original_filename: str,
    media_kind: str,
) -> str:
    original_filename = (original_filename or "").strip()

    if "." in original_filename:
        ext = original_filename.rsplit(".", 1)[-1].strip().lower()
        if ext:
            return ext[:12]

    guessed = mimetypes.guess_extension(mime_type or "") or ""

    if guessed:
        return guessed.lstrip(".").lower()

    if media_kind == "image":
        return "png"

    if media_kind == "video":
        return "mp4"

    return "bin"


# ---------------------------------------------------------------------
# ZIP generation
# ---------------------------------------------------------------------


def build_report_package_zip_bytes(
    report: Dict[str, Any],
    *,
    state: Optional[Dict[str, Any]] = None,
    demo_user_id: Optional[str] = None,
    include_metadata: bool = True,
) -> bytes:
    """
    Build PDF report package.

    ZIP contents:
    - faust_incident_summary.pdf
    - faust_conversation_timeline.pdf
    - report_metadata.json
    - evidence_media/* when media evidence is restorable
    """

    hydrated_state, media_files = hydrate_media_for_report_package(
        state or {},
        demo_user_id=demo_user_id,
    )

    pdf_generator = FaustPDFReportGenerator()
    pdf_files = pdf_generator.build_pdf_files(
        report=report,
        state=hydrated_state,
    )

    if not isinstance(pdf_files, dict) or not pdf_files:
        raise ValueError("PDF generator did not return any PDF files.")

    zip_buffer = io.BytesIO()

    with zipfile.ZipFile(zip_buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for filename, content in pdf_files.items():
            safe_filename = _safe_report_filename(str(filename))

            if not isinstance(content, bytes):
                raise ValueError(f"PDF content for {safe_filename} is not bytes.")

            zf.writestr(safe_filename, content)

        for filename, content in media_files.items():
            safe_path = _safe_zip_path(filename)
            zf.writestr(safe_path, content)

        if include_metadata:
            metadata = _build_metadata_for_zip(report)
            metadata["media_evidence"] = _build_media_evidence_metadata(
                hydrated_state=hydrated_state,
                media_files=media_files,
            )

            zf.writestr(
                "report_metadata.json",
                json.dumps(metadata, indent=2, ensure_ascii=False).encode("utf-8"),
            )

    zip_buffer.seek(0)
    return zip_buffer.getvalue()


def make_report_zip_filename(report: Dict[str, Any]) -> str:
    generated_at = str(report.get("generated_at") or datetime.now().isoformat())
    cleaned_timestamp = (
        generated_at.replace(":", "-")
        .replace(".", "-")
        .replace("T", "_")
        .replace(" ", "_")
    )

    scam_type = str(report.get("scam_type") or "report").strip().lower()
    scam_type = (
        scam_type.replace("/", "-")
        .replace("\\", "-")
        .replace(" ", "_")
        .replace(":", "")
    )

    if not scam_type:
        scam_type = "report"

    return f"faust_{scam_type}_{cleaned_timestamp}.zip"


def _safe_report_filename(filename: str) -> str:
    cleaned = filename.replace("\\", "/").split("/")[-1].strip()

    if not cleaned:
        return "faust_report_file.pdf"

    blocked_chars = ["<", ">", ":", '"', "|", "?", "*"]
    for ch in blocked_chars:
        cleaned = cleaned.replace(ch, "_")

    return cleaned


def _safe_zip_path(path: str) -> str:
    parts = []

    for part in str(path or "").replace("\\", "/").split("/"):
        part = part.strip()

        if not part or part in {".", ".."}:
            continue

        blocked_chars = ["<", ">", ":", '"', "|", "?", "*"]
        for ch in blocked_chars:
            part = part.replace(ch, "_")

        parts.append(part)

    if not parts:
        return "evidence_media/media.bin"

    return "/".join(parts)


def _build_media_evidence_metadata(
    *,
    hydrated_state: Dict[str, Any],
    media_files: Dict[str, bytes],
) -> Dict[str, Any]:
    messages = hydrated_state.get("messages", []) or []

    image_turns = 0
    video_turns = 0
    restored_image_turns = 0
    restored_video_turns = 0
    failed_media_turns = 0

    for msg in messages:
        if not isinstance(msg, dict):
            continue

        message_type = str(msg.get("message_type", "text") or "text").lower()
        media_kind = str(msg.get("media_kind", "") or "").lower()

        if message_type != "media":
            continue

        if media_kind == "image":
            image_turns += 1

            if str(msg.get("media_data_url", "") or "").startswith("data:image/"):
                restored_image_turns += 1

        elif media_kind == "video":
            video_turns += 1

            if str(msg.get("report_media_filename", "") or "").strip():
                restored_video_turns += 1

        if msg.get("media_restore_error"):
            failed_media_turns += 1

    return {
        "image_turns": image_turns,
        "video_turns": video_turns,
        "restored_image_turns": restored_image_turns,
        "restored_video_turns": restored_video_turns,
        "failed_media_turns": failed_media_turns,
        "media_files_included": sorted(list(media_files.keys())),
        "videos_embedded_in_pdf": False,
        "videos_included_as_package_files": True,
    }


def _build_metadata_for_zip(report: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "generated_at": report.get("generated_at", ""),
        "user_location": report.get("user_location", ""),
        "incident_status": report.get("incident_status", ""),
        "scam_status": report.get("scam_status", ""),
        "scam_type": report.get("scam_type", ""),
        "scam_first_flagged_turn": report.get("scam_first_flagged_turn"),
        "scam_first_flagged_source": report.get("scam_first_flagged_source"),
        "scam_first_flagged_reason": report.get("scam_first_flagged_reason"),
        "possible_victimization_turn": report.get("possible_victimization_turn"),
        "victimization_status": report.get("victimization_status"),
        "money_lost": report.get("money_lost"),
        "money_lost_amounts": report.get("money_lost_amounts", []),
        "payment_methods": report.get("payment_methods", []),
        "timeline_markers": report.get("timeline_markers", {}),
        "source_counts": report.get("source_counts", {}),
        "files_included": sorted(list((report.get("report_files", {}) or {}).keys())),
        "generator": "FAUST report package generator",
    }
