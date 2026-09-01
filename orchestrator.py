import copy
from typing import Any, Dict, List, Optional

from investigator import ConversationInvestigator
from artifact_trigger import ArtifactTrigger
from extractor import Extractor
from verifier import Verifier
from final_detector import FinalDetector
from advice_generator import AdviceGenerator
from conversation_detector import ConversationDetector
from conversation_advice_generator import ConversationAdviceGenerator


class ConversationOrchestrator:
    def __init__(self):
        self.investigator = ConversationInvestigator()
        self.artifact_trigger = ArtifactTrigger()
        self.extractor = Extractor()
        self.verifier = Verifier()
        self.final_detector = FinalDetector()
        self.advice_generator = AdviceGenerator()
        self.conversation_detector = ConversationDetector()
        self.conversation_advice_generator = ConversationAdviceGenerator()

    def create_initial_state(self) -> Dict[str, Any]:
        return {
            "messages": [],
            "investigator_state": {
                "summary": None,
                "last_investigated_count": 0,
                "investigation_runs": 0,
            },
            "investigation_history": [],
            "artifact_events": [],
            "verified_artifacts": {
                "urls": set(),
                "phone_numbers": set(),
                "emails": set(),
            },
            "verification_history": [],
            "single_message_detection_history": [],
            "conversation_detection_result": None,
            "conversation_detection_history": [],
            "conversation_user_friendly_output": None,
            "selected_language": "English",
        }

    def _is_sender_turn(self, message: Dict[str, Any]) -> bool:
        """
        Only sender-side turns are eligible for single-message scam detection.

        In the FAUST demo:
        - "User" = Recipient / possible victim / FAUST user
        - "Other Person" = Sender / person or account being evaluated

        Recipient turns are still conversation evidence, but they must not
        trigger Artifact Trigger, Verifier, or SMD.
        """
        return message.get("speaker") == "Other Person"

    def _ensure_verified_artifact_sets(self, state: Dict[str, Any]) -> None:
        """
        State may be restored from JSON, where sets can become lists.
        Normalize them back to sets before deduplication.
        """
        verified = state.setdefault(
            "verified_artifacts",
            {
                "urls": set(),
                "phone_numbers": set(),
                "emails": set(),
            },
        )

        for key in ["urls", "phone_numbers", "emails"]:
            value = verified.get(key, set())

            if isinstance(value, set):
                continue

            if isinstance(value, list):
                verified[key] = {str(item).lower() for item in value}
            else:
                verified[key] = set()

    def _normalize_artifact_values(
        self,
        extraction_result: Dict[str, Any],
    ) -> Dict[str, List[str]]:
        urls = extraction_result.get("URLs", "non")
        phones = extraction_result.get("phone_numbers", "non")
        emails = extraction_result.get("emails", "non")

        if urls == "non" or urls is None:
            urls = []
        if phones == "non" or phones is None:
            phones = []
        if emails == "non" or emails is None:
            emails = []

        return {
            "urls": list(urls) if isinstance(urls, list) else [],
            "phone_numbers": list(phones) if isinstance(phones, list) else [],
            "emails": list(emails) if isinstance(emails, list) else [],
        }

    def _find_new_artifacts(
        self,
        extraction_result: Dict[str, Any],
        verified_artifacts: Dict[str, set],
    ) -> Dict[str, List[str]]:
        normalized = self._normalize_artifact_values(extraction_result)

        new_urls = [
            u for u in normalized["urls"] if u.lower() not in verified_artifacts["urls"]
        ]
        new_phones = [
            p
            for p in normalized["phone_numbers"]
            if p.lower() not in verified_artifacts["phone_numbers"]
        ]
        new_emails = [
            e
            for e in normalized["emails"]
            if e.lower() not in verified_artifacts["emails"]
        ]

        return {
            "urls": new_urls,
            "phone_numbers": new_phones,
            "emails": new_emails,
        }

    def _mark_artifacts_verified(
        self,
        new_artifacts: Dict[str, List[str]],
        verified_artifacts: Dict[str, set],
    ) -> None:
        for url in new_artifacts["urls"]:
            verified_artifacts["urls"].add(url.lower())

        for phone in new_artifacts["phone_numbers"]:
            verified_artifacts["phone_numbers"].add(phone.lower())

        for email in new_artifacts["emails"]:
            verified_artifacts["emails"].add(email.lower())

    def _run_conversation_detector(
        self,
        state: Dict[str, Any],
        language: str = "English",
    ) -> None:
        result = self.conversation_detector.detect(state)
        state["conversation_detection_result"] = result

        user_friendly_output = None
        if result.get("is_scam", False):
            investigator_summary = state.get("investigator_state", {}).get(
                "summary", {}
            )
            recent_messages_text = self._format_recent_messages(
                state.get("messages", []),
                max_messages=8,
            )
            user_friendly_output = self.conversation_advice_generator.generate(
                investigator_summary=investigator_summary,
                conversation_detection_result=result,
                recent_messages_text=recent_messages_text,
                language=language,
            )

        state["conversation_user_friendly_output"] = user_friendly_output

        state["conversation_detection_history"].append(
            {
                "investigation_run": state["investigator_state"]["investigation_runs"],
                "message_count": len(state["messages"]),
                "result": result,
                "user_friendly_output": user_friendly_output,
                "user_friendly_output_language": language,
            }
        )

    def _format_recent_messages(
        self,
        messages: List[Dict[str, Any]],
        max_messages: int = 8,
    ) -> str:
        recent = messages[-max_messages:]
        lines = []
        for msg in recent:
            turn = msg.get("turn", "")
            speaker = msg.get("speaker", "Unknown")
            text = str(msg.get("text", "")).strip()
            lines.append(f"Turn {turn} | {speaker}: {text}")
        return "\n".join(lines)

    def _build_empty_message_event(
        self,
        message: Dict[str, Any],
        language: str,
        *,
        sender_pipeline_eligible: bool,
        skip_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "turn": message.get("turn"),
            "speaker": message.get("speaker"),
            "message_type": message.get("message_type", "text"),
            "media_kind": message.get("media_kind"),
            "sender_pipeline_eligible": sender_pipeline_eligible,
            "skip_reason": skip_reason,
            "trigger_result": {
                "should_trigger": False,
                "reason": skip_reason or "not_triggered",
            },
            "extraction_result": None,
            "verification_result": None,
            "single_message_detection_result": None,
            "user_friendly_output": None,
            "user_friendly_output_language": language,
            "new_artifacts": {
                "urls": [],
                "phone_numbers": [],
                "emails": [],
            },
        }

    def _run_sender_single_message_pipeline(
        self,
        message: Dict[str, Any],
        state: Dict[str, Any],
        message_event: Dict[str, Any],
        *,
        output_dir: str,
        language: str,
    ) -> None:
        """
        Runs the Artifact Trigger → Extractor → Verifier → SMD path.

        This method must only be called for sender-side turns.
        """
        trigger_result = self.artifact_trigger.detect(message)
        message_event["trigger_result"] = trigger_result

        if not trigger_result.get("should_trigger", False):
            return

        extraction_result = self.extractor.extract(message["text"])
        message_event["extraction_result"] = extraction_result

        new_artifacts = self._find_new_artifacts(
            extraction_result,
            state["verified_artifacts"],
        )
        message_event["new_artifacts"] = new_artifacts

        has_new_artifacts = any(
            [
                len(new_artifacts["urls"]) > 0,
                len(new_artifacts["phone_numbers"]) > 0,
                len(new_artifacts["emails"]) > 0,
            ]
        )

        if not has_new_artifacts:
            return

        filtered_extraction_result = dict(extraction_result)

        filtered_extraction_result["URLs"] = (
            new_artifacts["urls"] if new_artifacts["urls"] else "non"
        )
        filtered_extraction_result["phone_numbers"] = (
            new_artifacts["phone_numbers"] if new_artifacts["phone_numbers"] else "non"
        )
        filtered_extraction_result["emails"] = (
            new_artifacts["emails"] if new_artifacts["emails"] else "non"
        )
        filtered_extraction_result["is_URL"] = len(new_artifacts["urls"]) > 0

        verification_result = self.verifier.verify(
            sms_message=message["text"],
            extraction_result=filtered_extraction_result,
            output_dir=output_dir,
            reset_output_dir=False,
        )
        message_event["verification_result"] = verification_result

        detection_result = self.final_detector.detect(
            message["text"],
            verification_result,
        )
        detection_prompt = detection_result.pop("detection_prompt", "")

        user_friendly_output = None
        if detection_result.get("category", True):
            user_friendly_output = self.advice_generator.generate(
                message["text"],
                detection_result,
                language=language,
            )

        message_event["single_message_detection_result"] = detection_result
        message_event["user_friendly_output"] = user_friendly_output

        state["verification_history"].append(
            {
                "turn": message.get("turn"),
                "speaker": message.get("speaker"),
                "message_type": message.get("message_type", "text"),
                "media_kind": message.get("media_kind"),
                "message_text": message.get("text", ""),
                "verification_result": verification_result,
            }
        )

        state["single_message_detection_history"].append(
            {
                "turn": message.get("turn"),
                "speaker": message.get("speaker"),
                "message_type": message.get("message_type", "text"),
                "media_kind": message.get("media_kind"),
                "message_text": message.get("text", ""),
                "detection_result": detection_result,
                "user_friendly_output": user_friendly_output,
                "user_friendly_output_language": language,
                "detection_prompt": detection_prompt,
            }
        )

        self._mark_artifacts_verified(
            new_artifacts,
            state["verified_artifacts"],
        )

    def _record_investigation_history(
        self,
        state: Dict[str, Any],
    ) -> None:
        history = state.setdefault("investigation_history", [])

        investigator_state = state.get("investigator_state", {}) or {}
        summary = copy.deepcopy(investigator_state.get("summary") or {})

        if not summary:
            return

        message_count = int(
            investigator_state.get(
                "last_investigated_count",
                len(state.get("messages", [])),
            )
            or len(state.get("messages", []))
        )

        investigation_run = int(
            investigator_state.get("investigation_runs", 0) or 0
        )

        for item in history:
            if (
                item.get("message_count") == message_count
                and item.get("investigation_run") == investigation_run
            ):
                return

        history.append(
            {
                "message_count": message_count,
                "investigation_run": investigation_run,
                "summary": summary,
            }
        )

    def _run_investigator_loop(
        self,
        state: Dict[str, Any],
        *,
        language: str,
    ) -> None:
        while True:
            previous_count = state["investigator_state"]["last_investigated_count"]

            state["investigator_state"] = self.investigator.investigate(
                state["messages"],
                state["investigator_state"],
            )

            if state["investigator_state"]["last_investigated_count"] == previous_count:
                break

            self._record_investigation_history(state)
            self._run_conversation_detector(state, language=language)

    def process_message(
        self,
        message: Dict[str, Any],
        state: Optional[Dict[str, Any]] = None,
        output_dir: str = "output",
        language: str = "English",
        quota_context: Optional[Dict[str, Any]] = None,
        verifier_options: Optional[Dict[str, Any]] = None,
        **kwargs,
    ) -> Dict[str, Any]:
        if state is None:
            state = self.create_initial_state()

        self._ensure_verified_artifact_sets(state)

        state["selected_language"] = language

        normalized_message = copy.deepcopy(message)

        if "message_type" not in normalized_message:
            normalized_message["message_type"] = "text"

        if "text" not in normalized_message:
            normalized_message["text"] = ""

        state["messages"].append(copy.deepcopy(normalized_message))

        is_sender_turn = self._is_sender_turn(normalized_message)

        if is_sender_turn:
            message_event = self._build_empty_message_event(
                normalized_message,
                language,
                sender_pipeline_eligible=True,
            )

            self._run_sender_single_message_pipeline(
                normalized_message,
                state,
                message_event,
                output_dir=output_dir,
                language=language,
            )
        else:
            message_event = self._build_empty_message_event(
                normalized_message,
                language,
                sender_pipeline_eligible=False,
                skip_reason="recipient_turn_not_eligible_for_smd",
            )

        state["artifact_events"].append(message_event)

        self._run_investigator_loop(state, language=language)

        return state
