from __future__ import annotations

import copy
from datetime import datetime
import hashlib
import html
from typing import Any, Dict, List, Optional

import streamlit as st
import streamlit.components.v1 as components

from orchestrator import ConversationOrchestrator
from report_generator import FaustReportGenerator

APP_TITLE = "Faust"
APP_SUBTITLE = "Detection, Prevention, Reporting, and Recovery"

SUPPORTED_LANGUAGES = [
    "Arabic (العربية - Modern Standard Arabic)",
    "Bengali (বাংলা)",
    "Chinese (Mandarin - 中文)",
    "Dutch (Nederlands)",
    "English",
    "French (Français)",
    "German (Deutsch)",
    "Gujarati (ગુજરાતી)",
    "Hindi (हिन्दी)",
    "Indonesian (Bahasa Indonesia)",
    "Italian (Italiano)",
    "Japanese (日本語)",
    "Kannada (ಕನ್ನಡ)",
    "Korean (한국어)",
    "Malayalam (മലയാളം)",
    "Marathi (मराठी)",
    "Persian/Farsi (فارسی)",
    "Polish (Polski)",
    "Portuguese (Português)",
    "Punjabi (ਪੰਜਾਬੀ)",
    "Russian (Русский)",
    "Spanish (Español)",
    "Tamil (தமிழ்)",
    "Telugu (తెలుగు)",
    "Thai (ไทย)",
    "Turkish (Türkçe)",
    "Urdu (اردو)",
    "Vietnamese (Tiếng Việt)",
]

st.set_page_config(
    page_title="Faust · Scam Safety",
    layout="centered",
    page_icon="🛡️",
)

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&display=swap');

*, *::before, *::after { box-sizing: border-box; }

html, body, [class*="css"] {
    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
    background-color: #0A0F1A !important;
    color: #F8FAFC !important;
}

.stApp {
    background: radial-gradient(120% 100% at 50% 0%, #1E293B 0%, #020617 100%) !important;
}

.block-container {
    max-width: 1250px !important;
    padding-top: 2rem !important;
    padding-bottom: 3rem !important;
}

.stSelectbox label {
    color: #CBD5E1 !important;
    font-size: 0.8rem !important;
    font-weight: 700 !important;
    letter-spacing: 0.12em !important;
    text-transform: uppercase !important;
}

.stSelectbox > div > div {
    background: rgba(255, 255, 255, 0.03) !important;
    border: 1px solid rgba(255, 255, 255, 0.1) !important;
    border-radius: 12px !important;
    color: #F1F5F9 !important;
    font-size: 0.95rem !important;
    backdrop-filter: blur(10px) !important;
}

.stTextArea textarea {
    background: rgba(255, 255, 255, 0.02) !important;
    border: 1px solid rgba(255, 255, 255, 0.08) !important;
    border-radius: 16px !important;
    color: #F8FAFC !important;
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-size: 0.95rem !important;
    line-height: 1.6 !important;
    padding: 16px !important;
    caret-color: #3B82F6 !important;
    backdrop-filter: blur(12px) !important;
    box-shadow: 0 4px 24px -1px rgba(0, 0, 0, 0.2) !important;
}

.stTextArea textarea::placeholder { color: #475569 !important; }

.stButton > button {
    width: 100% !important;
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-size: 0.9rem !important;
    font-weight: 600 !important;
    border-radius: 12px !important;
    padding: 0.75rem 1.5rem !important;
    border: none !important;
    cursor: pointer !important;
    letter-spacing: 0.03em !important;
}

button[kind="secondary"] {
    background: linear-gradient(135deg, #1E293B 0%, #0F172A 100%) !important;
    border: 1px solid rgba(255,255,255,0.05) !important;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(255,255,255,0.05) !important;
}

button[kind="secondary"] p {
    color: #F8FAFC !important;
}

.alert-shell {
    border: 1px solid rgba(248, 113, 113, 0.35);
    background: linear-gradient(180deg, rgba(127, 29, 29, 0.35) 0%, rgba(69, 10, 10, 0.25) 100%);
    border-radius: 18px;
    padding: 1rem 1.05rem;
    margin-bottom: 1rem;
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.22);
    backdrop-filter: blur(12px);
}

.alert-title {
    font-size: 0.92rem;
    font-weight: 800;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #FCA5A5;
    margin-bottom: 0.45rem;
}

.alert-source {
    font-size: 0.8rem;
    color: #FECACA;
    margin-bottom: 0.55rem;
    font-weight: 600;
}

.alert-body {
    color: #F8FAFC;
    line-height: 1.6;
    font-size: 0.95rem;
}

.info-shell {
    border: 1px solid rgba(59, 130, 246, 0.22);
    background: rgba(30, 41, 59, 0.6);
    border-radius: 16px;
    padding: 0.85rem 1rem;
    margin-bottom: 1rem;
    backdrop-filter: blur(10px);
}

.info-title {
    color: #93C5FD;
    font-size: 0.8rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    margin-bottom: 0.35rem;
}

.info-body {
    color: #DBEAFE;
    font-size: 0.92rem;
    line-height: 1.5;
}

[data-testid="stStatusWidget"] { display: none !important; }
[data-testid="stDecoration"]   { display: none !important; }
[data-testid="stToolbar"]      { display: none !important; }
header[data-testid="stHeader"] { display: none !important; }
</style>
"""


def initialize_state() -> None:
    if "messages" not in st.session_state:
        st.session_state.messages = []
    if "orchestrator" not in st.session_state:
        st.session_state.orchestrator = ConversationOrchestrator()
    if "state" not in st.session_state:
        st.session_state.state = None
    if "turn" not in st.session_state:
        st.session_state.turn = 1
    if "user_input_key" not in st.session_state:
        st.session_state.user_input_key = 0
    if "other_input_key" not in st.session_state:
        st.session_state.other_input_key = 0
    if "pending_analysis" not in st.session_state:
        st.session_state.pending_analysis = None
    if "selected_language" not in st.session_state:
        st.session_state.selected_language = "English"
    if "last_submit_fingerprint" not in st.session_state:
        st.session_state.last_submit_fingerprint = None
    if "reporting_mode" not in st.session_state:
        st.session_state.reporting_mode = False
    if "report_output" not in st.session_state:
        st.session_state.report_output = None
    if "report_generator" not in st.session_state:
        st.session_state.report_generator = FaustReportGenerator()


def reset_conversation_state() -> None:
    st.session_state.messages = []
    st.session_state.state = None
    st.session_state.turn = 1
    st.session_state.user_input_key = 0
    st.session_state.other_input_key = 0
    st.session_state.pending_analysis = None
    st.session_state.last_submit_fingerprint = None
    st.session_state.reporting_mode = False
    st.session_state.report_output = None
    st.session_state.orchestrator = ConversationOrchestrator()
    st.session_state.report_generator = FaustReportGenerator()


def get_messages() -> List[Dict[str, Any]]:
    return st.session_state.get("messages", [])


def _dedupe_messages(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen_turns = set()
    deduped: List[Dict[str, Any]] = []
    for msg in messages:
        turn = msg.get("turn")
        if turn in seen_turns:
            continue
        seen_turns.add(turn)
        deduped.append(msg)
    deduped.sort(key=lambda m: int(m.get("turn", 0)))
    return deduped


def _make_submit_fingerprint(speaker: str, text: str) -> str:
    raw = f"{speaker}|{text.strip()}|{st.session_state.turn}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def process_message(speaker: str, text: str) -> bool:
    cleaned = text.strip()
    if not cleaned:
        return False

    fingerprint = _make_submit_fingerprint(speaker, cleaned)
    if st.session_state.last_submit_fingerprint == fingerprint:
        return False

    msg = {
        "turn": st.session_state.turn,
        "speaker": speaker,
        "text": cleaned,
        "timestamp": datetime.now().strftime("%H:%M"),
    }

    st.session_state.turn += 1
    st.session_state.last_submit_fingerprint = fingerprint
    st.session_state.messages = _dedupe_messages(
        st.session_state.messages + [copy.deepcopy(msg)]
    )
    st.session_state.pending_analysis = {
        "message": msg,
        "language": st.session_state.selected_language,
    }
    return True


def _run_backend_analysis() -> None:
    pending = st.session_state.pending_analysis
    st.session_state.pending_analysis = None

    if not pending:
        return

    msg = pending["message"]
    language = pending.get("language", st.session_state.selected_language)

    try:
        state_copy = copy.deepcopy(st.session_state.state)
        new_state = st.session_state.orchestrator.process_message(
            message=msg,
            state=state_copy,
            output_dir="frontend_output",
            language=language,
        )
        st.session_state.state = new_state
        backend_messages = new_state.get("messages", []) if new_state else []
        st.session_state.messages = _dedupe_messages(backend_messages)
    except Exception as e:
        print("Backend skipped:", e)


def get_frontend_alert(state: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    if not state:
        return None

    conversation_result = state.get("conversation_detection_result") or {}
    conversation_advice = str(state.get("conversation_user_friendly_output") or "").strip()
    if conversation_result.get("is_scam", False) and conversation_advice:
        return {
            "source": "Conversation-level detection",
            "message": conversation_advice,
        }

    history = state.get("single_message_detection_history", [])
    if history:
        latest = history[-1]
        detection_result = latest.get("detection_result", {}) or {}
        advice = str(latest.get("user_friendly_output") or "").strip()
        if detection_result.get("category", False) and advice:
            return {
                "source": f"Message-level detection · Turn {latest.get('turn', '?')}",
                "message": advice,
            }

    return None


def render_alert_box() -> None:
    alert = get_frontend_alert(st.session_state.get("state"))
    if not alert:
        return

    source = html.escape(alert["source"])
    body = html.escape(alert["message"]).replace("\n", "<br>")

    st.markdown(
        (
            '<div class="alert-shell">'
            '<div class="alert-title">Safety advice</div>'
            f'<div class="alert-source">{source}</div>'
            f'<div class="alert-body">{body}</div>'
            '</div>'
        ),
        unsafe_allow_html=True,
    )


def render_pending_info() -> None:
    if not st.session_state.get("pending_analysis"):
        return

    st.markdown(
        (
            '<div class="info-shell">'
            '<div class="info-title">Analyzing latest message</div>'
            '<div class="info-body">The message is already visible in the conversation. Faust is now checking it in the background.</div>'
            '</div>'
        ),
        unsafe_allow_html=True,
    )


def _get_investigator_summary(state: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not state:
        return {}
    return (state.get("investigator_state") or {}).get("summary") or {}


def _is_report_recommended(state: Optional[Dict[str, Any]]) -> bool:
    summary = _get_investigator_summary(state)
    return summary.get("scam_status") == "victim"


def render_report_entry() -> None:
    state = st.session_state.get("state")
    recommended = _is_report_recommended(state)
    summary = _get_investigator_summary(state)

    if recommended:
        conversation_summary = str(
            summary.get("conversation_summary")
            or "Faust found signs that this incident may need documentation."
        ).strip()

        body = html.escape(conversation_summary).replace("\n", "<br>")

        st.markdown(
            (
                '<div class="alert-shell">'
                '<div class="alert-title">Reporting recommended</div>'
                '<div class="alert-source">Faust Reporting Mode</div>'
                f'<div class="alert-body">{body}</div>'
                "</div>"
            ),
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            (
                '<div class="info-shell">'
                '<div class="info-title">Need to document this?</div>'
                '<div class="info-body">You can prepare a scam report at any time, even for an attempted scam or suspicious contact.</div>'
                "</div>"
            ),
            unsafe_allow_html=True,
        )

    if st.button("📝 Prepare scam report", key="btn_prepare_report", type="secondary"):
        st.session_state.reporting_mode = True
        st.session_state.report_output = None
        st.rerun()


def _render_evidence_list(title: str, items: List[str]) -> None:
    st.markdown(f"**{title}**")
    if items:
        for item in items:
            st.markdown(f"- {item}")
    else:
        st.markdown("- Not identified/provided")


def render_reporting_mode() -> None:
    if not st.session_state.get("reporting_mode"):
        return

    st.markdown("### 📝 Faust Reporting Mode")
    st.caption("Prepare a report from the current conversation. Fields below are optional; add anything Faust may not know yet.")

    location = st.text_input(
        "Your location / jurisdiction",
        placeholder="Example: Connecticut, USA",
        key="report_location",
    )

    summary = _get_investigator_summary(st.session_state.get("state"))
    scam_status = summary.get("scam_status", "unclear")

    st.caption(f"Faust scam status: {scam_status}")

    details = st.text_area(
        "Additional details",
        placeholder="Example: I sent $500 by gift card, clicked the link, shared my OTP, or only want to report an attempted scam.",
        height=130,
        key="report_additional_details",
    )

    col_generate, col_close = st.columns([2, 1])
    with col_generate:
        if st.button("Generate report", key="btn_generate_report", type="secondary"):
            st.session_state.report_output = st.session_state.report_generator.generate(
                st.session_state.get("state"),
                user_location=location,
                additional_details=details,
            )
            st.rerun()
    with col_close:
        if st.button("Close report mode", key="btn_close_report", type="secondary"):
            st.session_state.reporting_mode = False
            st.session_state.report_output = None
            st.rerun()

    report = st.session_state.get("report_output")
    if not report:
        return

    st.markdown("#### Incident summary")
    st.write(report.get("incident_summary", ""))

    st.markdown("#### Extracted evidence")
    evidence = report.get("extracted_evidence", {}) or {}
    _render_evidence_list("URLs", evidence.get("urls", []))
    _render_evidence_list("Phone numbers", evidence.get("phone_numbers", []))
    _render_evidence_list("Emails", evidence.get("emails", []))
    _render_evidence_list("Money lost amount(s)", evidence.get("money_lost_amounts", []))
    _render_evidence_list("Payment method(s)", evidence.get("payment_methods", []))
    _render_evidence_list("Claimed brands / identities", evidence.get("claimed_brands", []))

    st.markdown("#### Timeline")
    for event in report.get("timeline", []):
        st.markdown(f"- Turn {event.get('turn')} ({event.get('speaker')}): {event.get('event')}")

    st.markdown("#### Recovery checklist")
    for step in report.get("recovery_checklist", []):
        st.markdown(f"- {step}")

    st.markdown("#### Copy-paste report text")
    st.text_area(
        "Report text",
        value=report.get("copy_paste_report_text", ""),
        height=380,
        key="generated_report_text",
    )


def _build_chat_html(messages: List[Dict[str, Any]]) -> str:
    rows = ""
    for msg in messages:
        is_user = msg["speaker"] == "User"
        cls = "user" if is_user else "other"
        time_text = msg.get("timestamp", "Now")
        text_escaped = html.escape(str(msg["text"])).replace("\n", "<br>")

        read_receipt = (
            """<svg class="read-tick" viewBox="0 0 24 24"><path d="M18 7l-1.41-1.41-6.34 6.34 1.41 1.41L18 7zm4.24-1.41L11.66 16.17 7.48 12l-1.41 1.41L11.66 19l12-12-1.42-1.41zM.41 13.41L6 19l1.41-1.41L1.83 12 .41 13.41z" fill="currentColor"/></svg>"""
            if is_user
            else ""
        )

        time_html = (
            f"<div class='msg-time'>{time_text} {read_receipt}</div>"
            if is_user
            else f"<div class='msg-time'>{time_text}</div>"
        )

        rows += f"""
        <div class='msg-wrap {cls}'>
            <div class='msg-bubble'>
                <div class='msg-text'>{text_escaped}</div>
            </div>
            {time_html}
        </div>"""

    empty_html = "" if messages else """
    <div class='empty-state'>
        <div class='empty-heading'>No messages yet</div>
        <div class='empty-sub'>You haven't sent any messages.</div>
    </div>"""

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
    background: transparent;
    font-family: 'Roboto', -apple-system, sans-serif;
    padding: 20px 0;
    display: flex;
    justify-content: center;
    align-items: center;
    height: 100%;
}}
.phone-bezel {{
    width: 380px;
    height: 760px;
    background: #000000;
    border-radius: 36px;
    border: 12px solid #1a1a1a;
    box-shadow: 0 25px 50px -12px rgba(0,0,0,0.6), inset 0 0 0 2px #333;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    position: relative;
    background-image: linear-gradient(135deg, rgba(255,255,255,0.02) 0%, transparent 40%);
}}
.top-bar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 16px;
    background: #000000;
    color: #E2E2E2;
    z-index: 10;
}}
.top-left {{ display: flex; align-items: center; gap: 12px; }}
.top-right {{ display: flex; align-items: center; gap: 16px; color: #E2E2E2; }}
.icon {{ width: 24px; height: 24px; cursor: pointer; }}
.contact-avatar {{
    width: 44px; height: 44px; border-radius: 8px; background: #FFFFFF;
    display: flex; align-items: flex-end; justify-content: center; overflow: hidden;
}}
.contact-info {{ display: flex; flex-direction: column; }}
.contact-name {{ font-size: 16px; font-weight: 500; color: #E2E2E2; }}
.contact-status {{ font-size: 12px; color: #8E8E8E; }}
.chat-scroll {{
    flex: 1; overflow-y: auto; padding: 16px; display: flex;
    flex-direction: column; scroll-behavior: smooth;
}}
.chat-scroll::-webkit-scrollbar {{ width: 0px; }}
.empty-state {{
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    height: 100%; gap: 8px; text-align: center;
}}
.empty-heading {{ font-size: 16px; font-weight: 500; color: #E2E2E2; }}
.empty-sub {{ font-size: 14px; color: #8E8E8E; }}
.msg-wrap {{ display: flex; flex-direction: column; margin-bottom: 2px; }}
.msg-wrap.user {{ align-items: flex-end; }}
.msg-wrap.other {{ align-items: flex-start; }}
.msg-bubble {{ max-width: 85%; padding: 10px 14px; font-size: 15px; line-height: 1.4; word-break: break-word; }}
.msg-wrap.user .msg-bubble {{ background: #A8C7FA; color: #041E49; border-radius: 20px 4px 20px 20px; }}
.msg-wrap.other .msg-bubble {{ background: #303030; color: #E2E2E2; border-radius: 4px 20px 20px 20px; }}
.msg-time {{
    font-size: 11px; color: #8E8E8E; margin-top: 4px; margin-bottom: 12px;
    font-weight: 500; display: flex; align-items: center; gap: 4px;
}}
.read-tick {{ width: 16px; height: 16px; color: #A8C7FA; }}
.fake-input-bar {{
    display: flex; align-items: center; padding: 12px 16px 20px 16px;
    background: #000000; gap: 12px;
}}
.fake-input-pill {{
    flex: 1; background: #1F1F1F; border-radius: 24px; padding: 12px 16px;
    color: #8E8E8E; font-size: 15px; display: flex; align-items: center; justify-content: space-between;
}}
.fake-input-icon {{ color: #E2E2E2; width: 24px; height: 24px; }}
.emoji-icon {{ width: 20px; height: 20px; color: #8E8E8E; }}
</style>
</head>
<body>
<div class="phone-bezel">
    <div class="top-bar">
        <div class="top-left">
            <svg class="icon" viewBox="0 0 24 24"><path d="M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z" fill="currentColor"/></svg>
            <div class="contact-avatar">
                <svg viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg" style="width:90%; height:90%; margin-bottom:-5px;">
                    <path d="M15,100 C15,65 35,60 50,60 C65,60 85,65 85,100 Z" fill="#363433"/>
                    <rect x="42" y="50" width="16" height="20" fill="#FCE1BE"/>
                    <path d="M40,60 L50,72 L60,60 L50,80 Z" fill="#FFFFFF"/>
                    <polygon points="48,70 52,70 53,90 50,96 47,90" fill="#CD5C5C"/>
                    <path d="M34,40 C34,25 66,25 66,40 C66,52 58,60 50,60 C42,60 34,52 34,40 Z" fill="#FCE1BE"/>
                    <path d="M30,35 C30,15 65,12 70,30 C72,38 70,45 66,45 C66,28 50,22 42,25 C36,28 34,35 34,40 C32,40 30,38 30,35 Z" fill="#8B6508"/>
                </svg>
            </div>
            <div class="contact-info">
                <div class="contact-name">Unknown sender</div>
                <div class="contact-status">Conversation simulator</div>
            </div>
        </div>
        <div class="top-right">
            <svg class="icon" viewBox="0 0 24 24"><path d="M17 10.5V7c0-.55-.45-1-1-1H4c-.55 0-1 .45-1 1v10c0 .55.45 1 1 1h12c.55 0 1-.45 1-1v-3.5l4 4v-11l-4 4zM15 16H5V8h10v8z" fill="currentColor"/></svg>
            <svg class="icon" viewBox="0 0 24 24"><path d="M20 15.5c-1.25 0-2.45-.2-3.57-.57-.35-.11-.74-.03-1.02.24l-2.2 2.2c-2.83-1.44-5.15-3.75-6.59-6.59l2.2-2.21c.28-.26.36-.65.25-1C8.7 6.45 8.5 5.25 8.5 4c0-.55-.45-1-1-1H4c-.55 0-1 .45-1 1 0 9.39 7.61 17 17 17 .55 0 1-.45 1-1v-3.5c0-.55-.45-1-1-1z" fill="currentColor"/></svg>
        </div>
    </div>
    <div class="chat-scroll" id="chatScroll">{empty_html}{rows}</div>
    <div class="fake-input-bar">
        <svg class="fake-input-icon" viewBox="0 0 24 24"><path d="M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6v2z" fill="currentColor"/></svg>
        <div class="fake-input-pill">Text message
            <svg class="emoji-icon" viewBox="0 0 24 24"><path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm3.5-9c.83 0 1.5-.67 1.5-1.5S16.33 8 15.5 8 14 8.67 14 9.5s.67 1.5 1.5 1.5zm-7 0c.83 0 1.5-.67 1.5-1.5S9.33 8 8.5 8 7 8.67 7 9.5 7.67 11 8.5 11zm3.5 6.5c2.33 0 4.31-1.46 5.11-3.5H6.89c.8 2.04 2.78 3.5 5.11 3.5z" fill="currentColor"/></svg>
        </div>
        <svg class="fake-input-icon" viewBox="0 0 24 24"><path d="M12 14c1.66 0 3-1.34 3-3V5c0-1.66-1.34-3-3-3S9 3.34 9 5v6c0 1.66 1.34 3 3 3zm5-3c0 2.76-2.24 5-5 5s-5-2.24-5-5H5c0 3.53 2.61 6.43 6 6.92V21h2v-3.08c3.39-.49 6-3.39 6-6.92h-2z" fill="currentColor"/></svg>
    </div>
</div>
<script>
var el = document.getElementById('chatScroll');
if (el) el.scrollTo({{ top: el.scrollHeight, behavior: 'smooth' }});
</script>
</body>
</html>"""


def main() -> None:
    initialize_state()

    if st.session_state.pending_analysis:
        _run_backend_analysis()
        st.rerun()

    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)
    st.markdown("## 🛡️ Faust")
    st.markdown(
        f"<div style='color:#CBD5E1;font-size:1rem;font-weight:400;margin-top:-6px;margin-bottom:4px;'>{APP_SUBTITLE}</div>",
        unsafe_allow_html=True,
    )
    st.markdown("<hr style='margin:0.6rem 0 1rem 0;border-color:#1E2D45'>", unsafe_allow_html=True)

    selected = st.selectbox(
        "Advice Language",
        options=SUPPORTED_LANGUAGES,
        index=SUPPORTED_LANGUAGES.index(st.session_state.selected_language)
        if st.session_state.selected_language in SUPPORTED_LANGUAGES
        else SUPPORTED_LANGUAGES.index("English"),
        label_visibility="visible",
    )
    st.session_state.selected_language = selected

    col_left, col_center, col_right = st.columns([1, 1.4, 1], gap="large")

    with col_center:
        render_alert_box()
        render_pending_info()
        render_report_entry()
        components.html(_build_chat_html(get_messages()), height=800, scrolling=False)
        render_reporting_mode()
        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        if st.button("🗑  Clear Conversation", key="btn_clear", type="secondary"):
            reset_conversation_state()
            st.rerun()

    with col_left:
        st.markdown("<div style='height:76px'></div>", unsafe_allow_html=True)
        st.markdown("<p style='color:#3B82F6; font-size:0.85rem; font-weight:800; letter-spacing:0.12em; margin-bottom:6px; margin-left:4px'>USER</p>", unsafe_allow_html=True)
        user_key = f"user_input_{st.session_state.user_input_key}"
        st.text_area(
            "User",
            placeholder="Type a message from the user side…",
            height=150,
            key=user_key,
            label_visibility="collapsed",
        )
        if st.button("Send as User ↑", key="btn_user", type="secondary"):
            if process_message("User", st.session_state[user_key]):
                st.session_state.user_input_key += 1
                st.rerun()

    with col_right:
        st.markdown("<div style='height:76px'></div>", unsafe_allow_html=True)
        st.markdown("<p style='color:#EF4444; font-size:0.85rem; font-weight:800; letter-spacing:0.12em; margin-bottom:6px; margin-left:4px'>OTHER PERSON</p>", unsafe_allow_html=True)
        other_key = f"other_input_{st.session_state.other_input_key}"
        st.text_area(
            "Other Person",
            placeholder="Type a message from the other person side…",
            height=150,
            key=other_key,
            label_visibility="collapsed",
        )
        if st.button("Send as Other Person ↑", key="btn_other", type="secondary"):
            if process_message("Other Person", st.session_state[other_key]):
                st.session_state.other_input_key += 1
                st.rerun()


if __name__ == "__main__":
    main()
