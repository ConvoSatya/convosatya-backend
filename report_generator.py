from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional


class FaustReportGenerator:
    def generate(
        self,
        state: Optional[Dict[str, Any]],
        user_location: str = "",
        incident_status: str = "",
        additional_details: str = "",
    ) -> Dict[str, Any]:
        state = state or {}

        messages = state.get("messages", []) or []
        investigator_summary = (
            state.get("investigator_state", {}).get("summary", {}) or {}
        )
        conversation_result = state.get("conversation_detection_result", {}) or {}

        timeline_markers = self._build_timeline_markers(state)

        scam_status = self._normalize_scam_status(
            investigator_summary.get("scam_status", "unclear")
        )

        derived_incident_status = self._derive_incident_status(scam_status)

        # Allow future UI override only if a meaningful value is passed.
        final_incident_status = (
            incident_status.strip()
            if isinstance(incident_status, str) and incident_status.strip()
            else derived_incident_status
        )

        artifacts = self._collect_artifacts_from_state(state)

        # Add investigator-level identities into report evidence.
        self._add_investigator_identities_to_artifacts(
            artifacts=artifacts,
            investigator_summary=investigator_summary,
        )

        money_lost = self._as_bool(investigator_summary.get("money_lost", False))
        money_lost_amounts = self._normalize_list(
            investigator_summary.get("money_lost_amounts", [])
        )
        payment_methods = self._normalize_list(
            investigator_summary.get("payment_methods", [])
        )

        # If a historical victim marker exists, prefer its money/payment details
        # for report-level victimization fields when current summary is missing them.
        marker_money_lost = self._as_bool(timeline_markers.get("money_lost", False))
        marker_amounts = self._normalize_list(
            timeline_markers.get("money_lost_amounts", [])
        )
        marker_payment_methods = self._normalize_list(
            timeline_markers.get("payment_methods", [])
        )

        if marker_money_lost and not money_lost:
            money_lost = True

        if marker_amounts and not money_lost_amounts:
            money_lost_amounts = marker_amounts

        if marker_payment_methods and not payment_methods:
            payment_methods = marker_payment_methods

        scam_type = self._choose_scam_type(
            conversation_result=conversation_result,
            investigator_summary=investigator_summary,
        )

        threat_level = investigator_summary.get("threat_level", "none") or "none"
        conversation_summary = (
            investigator_summary.get("conversation_summary", "") or ""
        ).strip()

        transcript = self._format_transcript(messages)

        incident_summary = self._build_incident_summary(
            conversation_summary=conversation_summary,
            additional_details=additional_details,
        )

        recovery_checklist = self._build_recovery_checklist(
            incident_status=final_incident_status,
            scam_status=scam_status,
            money_lost=money_lost,
            money_lost_amounts=money_lost_amounts,
            payment_methods=payment_methods,
            artifacts=artifacts,
            timeline_markers=timeline_markers,
        )

        copy_paste_report_text = self._build_copy_paste_report(
            user_location=user_location,
            incident_status=final_incident_status,
            scam_status=scam_status,
            scam_type=scam_type,
            incident_summary=incident_summary,
            additional_details=additional_details,
            artifacts=artifacts,
            money_lost=money_lost,
            money_lost_amounts=money_lost_amounts,
            payment_methods=payment_methods,
            transcript=transcript,
            timeline_markers=timeline_markers,
        )

        generated_at = datetime.now().isoformat(timespec="seconds")

        report_files = self._build_report_files(
            generated_at=generated_at,
            user_location=user_location,
            incident_status=final_incident_status,
            scam_status=scam_status,
            scam_type=scam_type,
            incident_summary=incident_summary,
            additional_details=additional_details,
            artifacts=artifacts,
            money_lost=money_lost,
            money_lost_amounts=money_lost_amounts,
            payment_methods=payment_methods,
            recovery_checklist=recovery_checklist,
            transcript=transcript,
            timeline_markers=timeline_markers,
        )

        return {
            "generated_at": generated_at,
            "user_location": user_location.strip() if user_location else "",
            "incident_status": final_incident_status,
            "scam_status": scam_status,
            "scam_type": scam_type,
            "scam_first_flagged_turn": timeline_markers.get("scam_first_flagged_turn"),
            "scam_first_flagged_source": timeline_markers.get(
                "scam_first_flagged_source"
            ),
            "scam_first_flagged_reason": timeline_markers.get(
                "scam_first_flagged_reason"
            ),
            "possible_victimization_turn": timeline_markers.get(
                "possible_victimization_turn"
            ),
            "victimization_status": timeline_markers.get("victimization_status"),
            "timeline_markers": timeline_markers,
            # Kept for internal/debug display, but not included in user-facing report files.
            "threat_level": threat_level,
            "incident_summary": incident_summary,
            "extracted_evidence": {
                **artifacts,
                "money_lost": money_lost,
                "money_lost_amounts": money_lost_amounts,
                "payment_methods": payment_methods,
            },
            "conversation_transcript": transcript,
            "recovery_checklist": recovery_checklist,
            # Keep for now as a fallback/internal preview.
            "copy_paste_report_text": copy_paste_report_text,
            # Main output for the reporting workflow.
            "report_files": report_files,
            "source_counts": {
                "messages": len(messages),
                "verification_history_items": len(
                    state.get("verification_history", []) or []
                ),
                "artifact_events": len(state.get("artifact_events", []) or []),
                "single_message_detection_items": len(
                    state.get("single_message_detection_history", []) or []
                ),
                "conversation_detection_items": len(
                    state.get("conversation_detection_history", []) or []
                ),
                "investigation_history_items": len(
                    state.get("investigation_history", []) or []
                ),
            },
        }

    # ------------------------------------------------------------------
    # Timeline marker helpers
    # ------------------------------------------------------------------

    def _build_timeline_markers(self, state: Dict[str, Any]) -> Dict[str, Any]:
        smd_marker = self._find_first_smd_flag(state)
        csd_marker = self._find_first_csd_flag(state)
        first_flag = self._earliest_by_turn([m for m in [smd_marker, csd_marker] if m])

        victim_marker = self._find_first_victimization_marker(state)

        latest_investigator_summary = (
            state.get("investigator_state", {}).get("summary", {}) or {}
        )

        return {
            "scam_first_flagged_turn": first_flag.get("turn") if first_flag else None,
            "scam_first_flagged_source": (
                first_flag.get("source") if first_flag else None
            ),
            "scam_first_flagged_reason": first_flag.get("reason") if first_flag else "",
            "message_level_flagged_turn": (
                smd_marker.get("turn") if smd_marker else None
            ),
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
                    latest_investigator_summary.get("scam_status", "unclear")
                    or "unclear"
                )
            ),
            "money_lost": self._as_bool(
                victim_marker.get("money_lost")
                if victim_marker
                else latest_investigator_summary.get("money_lost", False)
            ),
            "money_lost_amounts": self._normalize_list(
                victim_marker.get("money_lost_amounts")
                if victim_marker
                else latest_investigator_summary.get("money_lost_amounts", [])
            ),
            "payment_methods": self._normalize_list(
                victim_marker.get("payment_methods")
                if victim_marker
                else latest_investigator_summary.get("payment_methods", [])
            ),
        }

    def _find_first_smd_flag(self, state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        candidates: List[Dict[str, Any]] = []

        for item in state.get("single_message_detection_history", []) or []:
            if not isinstance(item, dict):
                continue

            detection_result = item.get("detection_result", {}) or {}

            if not isinstance(detection_result, dict):
                continue

            if not self._as_bool(detection_result.get("category", False)):
                continue

            turn = self._safe_int(item.get("turn"))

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
                    "reason": self._compact_text(reason),
                }
            )

        return self._earliest_by_turn(candidates)

    def _find_first_csd_flag(self, state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        candidates: List[Dict[str, Any]] = []

        for item in state.get("conversation_detection_history", []) or []:
            if not isinstance(item, dict):
                continue

            result = item.get("result", {}) or {}

            if not isinstance(result, dict):
                continue

            if not self._as_bool(result.get("is_scam", False)):
                continue

            turn = self._safe_int(item.get("message_count"))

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
                    "reason": self._compact_text(reason),
                    "scam_type": result.get("scam_type", "unknown"),
                }
            )

        return self._earliest_by_turn(candidates)

    def _find_first_victimization_marker(
        self,
        state: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        candidates: List[Dict[str, Any]] = []

        for item in state.get("investigation_history", []) or []:
            if not isinstance(item, dict):
                continue

            summary = item.get("summary", {}) or {}

            if not isinstance(summary, dict):
                continue

            scam_status = str(
                summary.get("scam_status", "unclear") or "unclear"
            ).lower()

            if scam_status != "victim":
                continue

            turn = self._safe_int(item.get("message_count"))

            if turn is None:
                continue

            candidates.append(
                {
                    "turn": turn,
                    "status": scam_status,
                    "money_lost": self._as_bool(summary.get("money_lost", False)),
                    "money_lost_amounts": self._normalize_list(
                        summary.get("money_lost_amounts", [])
                    ),
                    "payment_methods": self._normalize_list(
                        summary.get("payment_methods", [])
                    ),
                }
            )

        first = self._earliest_by_turn(candidates)

        if first:
            return first

        investigator_state = state.get("investigator_state", {}) or {}
        summary = investigator_state.get("summary", {}) or {}

        if not isinstance(summary, dict):
            return None

        scam_status = str(summary.get("scam_status", "unclear") or "unclear").lower()

        if scam_status != "victim":
            return None

        turn = self._safe_int(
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
            "money_lost": self._as_bool(summary.get("money_lost", False)),
            "money_lost_amounts": self._normalize_list(
                summary.get("money_lost_amounts", [])
            ),
            "payment_methods": self._normalize_list(summary.get("payment_methods", [])),
        }

    def _earliest_by_turn(
        self,
        items: List[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        valid = []

        for item in items:
            turn = self._safe_int(item.get("turn"))

            if turn is None:
                continue

            copied = dict(item)
            copied["turn"] = turn
            valid.append(copied)

        if not valid:
            return None

        return sorted(valid, key=lambda x: x["turn"])[0]

    def _safe_int(self, value: Any) -> Optional[int]:
        try:
            if value is None:
                return None
            return int(value)
        except Exception:
            return None

    def _compact_text(self, value: Any, max_chars: int = 450) -> str:
        text = str(value or "").strip()

        if not text:
            return ""

        text = " ".join(text.split())

        if len(text) <= max_chars:
            return text

        return text[: max_chars - 3].rstrip() + "..."

    # ------------------------------------------------------------------
    # Normalization helpers
    # ------------------------------------------------------------------

    def _as_bool(self, value: Any) -> bool:
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in {"true", "1", "yes", "y"}

    def _normalize_list(self, value: Any) -> List[str]:
        if value in [None, "non", "none", "null", ""]:
            return []

        if isinstance(value, list):
            return [str(x).strip() for x in value if str(x).strip()]

        if isinstance(value, set):
            return [str(x).strip() for x in value if str(x).strip()]

        if isinstance(value, tuple):
            return [str(x).strip() for x in value if str(x).strip()]

        text = str(value).strip()
        return [text] if text else []

    def _normalize_scam_status(self, value: Any) -> str:
        scam_status = str(value or "unclear").strip().lower()
        allowed = {"not_scammed", "at_risk", "victim", "unclear"}
        return scam_status if scam_status in allowed else "unclear"

    def _derive_incident_status(self, scam_status: str) -> str:
        if scam_status == "victim":
            return "successful_scam"
        if scam_status == "at_risk":
            return "attempted_scam"
        if scam_status == "unclear":
            return "unclear"

        # If the system thinks not_scammed but the user manually opens
        # Reporting Mode, do not call it a scam. Use neutral wording.
        return "user_reported_concern"

    def _dedupe_preserve_order(self, values: List[str]) -> List[str]:
        seen = set()
        output = []

        for value in values:
            cleaned = str(value).strip()
            if not cleaned:
                continue

            key = cleaned.lower()
            if key in seen:
                continue

            seen.add(key)
            output.append(cleaned)

        return output

    # ------------------------------------------------------------------
    # State-based evidence collection
    # ------------------------------------------------------------------

    def _collect_artifacts_from_state(
        self, state: Dict[str, Any]
    ) -> Dict[str, List[str]]:
        urls: List[str] = []
        phone_numbers: List[str] = []
        emails: List[str] = []
        claimed_brands: List[str] = []
        verification_notes: List[str] = []

        for item in state.get("verification_history", []) or []:
            verification_result = item.get("verification_result", {}) or {}

            self._collect_from_verification_result(
                verification_result=verification_result,
                urls=urls,
                phone_numbers=phone_numbers,
                emails=emails,
                claimed_brands=claimed_brands,
                verification_notes=verification_notes,
            )

        for event in state.get("artifact_events", []) or []:
            extraction_result = event.get("extraction_result", {}) or {}
            new_artifacts = event.get("new_artifacts", {}) or {}

            self._extend_if_list(urls, extraction_result.get("URLs"))
            self._extend_if_list(phone_numbers, extraction_result.get("phone_numbers"))
            self._extend_if_list(emails, extraction_result.get("emails"))
            self._extend_if_list(claimed_brands, extraction_result.get("brands"))

            self._extend_if_list(urls, new_artifacts.get("urls"))
            self._extend_if_list(phone_numbers, new_artifacts.get("phone_numbers"))
            self._extend_if_list(emails, new_artifacts.get("emails"))

        return {
            "urls": self._dedupe_preserve_order(urls),
            "phone_numbers": self._dedupe_preserve_order(phone_numbers),
            "emails": self._dedupe_preserve_order(emails),
            "claimed_brands": self._dedupe_preserve_order(claimed_brands),
            "verification_notes": self._dedupe_preserve_order(verification_notes),
        }

    def _add_investigator_identities_to_artifacts(
        self,
        artifacts: Dict[str, List[str]],
        investigator_summary: Dict[str, Any],
    ) -> None:
        claimed_identity = str(
            investigator_summary.get("claimed_identity", "") or ""
        ).strip()
        inferred_identity = str(
            investigator_summary.get("inferred_identity", "") or ""
        ).strip()

        identities = artifacts.setdefault("claimed_brands", [])

        if claimed_identity and claimed_identity.upper() != "N/A":
            identities.append(claimed_identity)

        if inferred_identity and inferred_identity.upper() != "N/A":
            identities.append(inferred_identity)

        artifacts["claimed_brands"] = self._dedupe_preserve_order(identities)

    def _collect_from_verification_result(
        self,
        verification_result: Dict[str, Any],
        urls: List[str],
        phone_numbers: List[str],
        emails: List[str],
        claimed_brands: List[str],
        verification_notes: List[str],
    ) -> None:
        self._extend_if_list(phone_numbers, verification_result.get("phone_numbers"))
        self._extend_if_list(emails, verification_result.get("emails"))
        self._extend_if_list(claimed_brands, verification_result.get("brands"))

        urls_data = verification_result.get("URLs", "non")
        if isinstance(urls_data, dict):
            for _, url_data in urls_data.items():
                if not isinstance(url_data, dict):
                    continue

                raw_url = url_data.get("URL")
                final_url = url_data.get("final_URL")

                if raw_url:
                    urls.append(str(raw_url).strip())
                if final_url and final_url != raw_url:
                    urls.append(str(final_url).strip())

                html_summary = url_data.get("html_summary")
                if html_summary and html_summary != "non":
                    verification_notes.append(
                        f"URL content summary: {str(html_summary).strip()}"
                    )

                url_valid = url_data.get("url_valid", None)
                url_reason = url_data.get("url_validity_reason", "")
                if url_valid is not None:
                    verification_notes.append(
                        f"URL validity: {raw_url or final_url} | valid={url_valid} | reason={url_reason}"
                    )

        elif isinstance(urls_data, list):
            self._extend_if_list(urls, urls_data)

        brand_contact_verification = verification_result.get(
            "brand_contact_verification", "non"
        )

        if isinstance(brand_contact_verification, dict):
            brand_verification = brand_contact_verification.get(
                "brand_verification", {}
            )

            if isinstance(brand_verification, dict):
                claimed_brand = brand_verification.get("claimed_brand")
                match = brand_verification.get("match")
                reasoning = brand_verification.get("reasoning")

                if claimed_brand and claimed_brand != "non":
                    claimed_brands.append(str(claimed_brand).strip())

                if reasoning:
                    verification_notes.append(
                        f"Brand verification: claimed_brand={claimed_brand}; match={match}; reasoning={reasoning}"
                    )

            contact_verification = brand_contact_verification.get(
                "contact_verification", {}
            )

            if isinstance(contact_verification, dict):
                phones = contact_verification.get("phones", {})
                ems = contact_verification.get("emails", {})

                if isinstance(phones, dict):
                    for phone, data in phones.items():
                        if phone:
                            phone_numbers.append(str(phone).strip())

                        if isinstance(data, dict):
                            verification_notes.append(
                                "Phone verification: "
                                f"{phone}; match={data.get('match')}; "
                                f"reasoning={data.get('reasoning')}"
                            )

                if isinstance(ems, dict):
                    for email, data in ems.items():
                        if email:
                            emails.append(str(email).strip())

                        if isinstance(data, dict):
                            verification_notes.append(
                                "Email verification: "
                                f"{email}; match={data.get('match')}; "
                                f"reasoning={data.get('reasoning')}"
                            )

    def _extend_if_list(self, target: List[str], value: Any) -> None:
        if value in [None, "non", "none", "null", ""]:
            return

        if isinstance(value, list):
            for item in value:
                cleaned = str(item).strip()
                if cleaned:
                    target.append(cleaned)
            return

        if isinstance(value, set):
            for item in value:
                cleaned = str(item).strip()
                if cleaned:
                    target.append(cleaned)
            return

        if isinstance(value, tuple):
            for item in value:
                cleaned = str(item).strip()
                if cleaned:
                    target.append(cleaned)
            return

        cleaned = str(value).strip()
        if cleaned:
            target.append(cleaned)

    # ------------------------------------------------------------------
    # Report construction
    # ------------------------------------------------------------------

    def _choose_scam_type(
        self,
        conversation_result: Dict[str, Any],
        investigator_summary: Dict[str, Any],
    ) -> str:
        scam_type = str(conversation_result.get("scam_type", "") or "").strip()

        if scam_type and scam_type.lower() not in {"unknown", "n/a", "none"}:
            return scam_type

        inferred_identity = str(
            investigator_summary.get("inferred_identity", "") or ""
        ).strip()

        if inferred_identity and inferred_identity.upper() != "N/A":
            return inferred_identity

        return "unknown or unspecified scam type"

    def _build_incident_summary(
        self,
        conversation_summary: str,
        additional_details: str = "",
    ) -> str:

        cleaned_summary = str(conversation_summary or "").strip()

        if cleaned_summary:
            return cleaned_summary

        cleaned_details = str(additional_details or "").strip()

        if cleaned_details:
            return cleaned_details

        return "No incident summary available."

    def _build_recovery_checklist(
        self,
        incident_status: str,
        scam_status: str,
        money_lost: bool,
        money_lost_amounts: List[str],
        payment_methods: List[str],
        artifacts: Dict[str, List[str]],
        timeline_markers: Dict[str, Any],
    ) -> List[str]:
        checklist = [
            "Stop communicating with the suspected scammer.",
            "Save screenshots, messages, phone numbers, emails, links, receipts, and transaction records.",
            "Do not send additional money, verification codes, passwords, or identity documents.",
        ]

        if timeline_markers.get("scam_first_flagged_turn") is not None:
            checklist.append(
                f"Preserve the conversation around Turn {timeline_markers.get('scam_first_flagged_turn')}, where Faust first flagged scam risk."
            )

        if timeline_markers.get("possible_victimization_turn") is not None:
            checklist.append(
                f"Preserve the evidence around Turn {timeline_markers.get('possible_victimization_turn')}, where possible user victimization is indicated."
            )

        if scam_status == "victim" or incident_status == "successful_scam":
            checklist.append(
                "Consider filing reports with the relevant fraud-reporting agency, local police, and any affected financial institution or platform."
            )

        if money_lost or money_lost_amounts:
            checklist.append(
                "Contact the bank, card issuer, payment app, crypto exchange, wire service, or gift card issuer immediately to report the loss and ask whether recovery or dispute options exist."
            )

        if payment_methods:
            checklist.append(
                "When contacting the payment provider, mention the payment method(s): "
                + ", ".join(payment_methods)
                + "."
            )

        if artifacts.get("urls"):
            checklist.append(
                "Do not open suspicious links again. If credentials were entered on a linked page, change the affected passwords immediately."
            )

        if artifacts.get("emails") or artifacts.get("phone_numbers"):
            checklist.append(
                "Do not continue through the suspicious phone numbers or emails. Contact the real organization through its official website or app instead."
            )

        return checklist

    def _format_transcript(self, messages: List[Dict[str, Any]]) -> str:
        if not messages:
            return "No conversation transcript was available."

        lines = []

        for msg in messages:
            turn = msg.get("turn", "")
            speaker = msg.get("speaker", "Unknown")
            message_type = str(msg.get("message_type", "text") or "text").strip()
            media_kind = str(msg.get("media_kind", "") or "").strip()
            text = str(msg.get("text", "") or "").strip()

            media_analysis = msg.get("media_analysis", {}) or {}
            caption = ""

            if isinstance(media_analysis, dict):
                caption = str(media_analysis.get("caption", "") or "").strip()

            if message_type == "media":
                label = f"Turn {turn} | {speaker} | Media"
                if media_kind:
                    label += f" ({media_kind})"

                lines.append(label)

                if caption:
                    lines.append(f"Caption: {caption}")
                elif text:
                    lines.append(f"Caption: {text}")

                lines.append("")
                continue

            if not text:
                continue

            lines.append(f"Turn {turn} | {speaker}: {text}")

        return (
            "\n".join(lines).strip()
            if lines
            else "No conversation transcript was available."
        )

    # ------------------------------------------------------------------
    # Report files
    # ------------------------------------------------------------------

    def _build_report_files(
        self,
        generated_at: str,
        user_location: str,
        incident_status: str,
        scam_status: str,
        scam_type: str,
        incident_summary: str,
        additional_details: str,
        artifacts: Dict[str, List[str]],
        money_lost: bool,
        money_lost_amounts: List[str],
        payment_methods: List[str],
        recovery_checklist: List[str],
        transcript: str,
        timeline_markers: Dict[str, Any],
    ) -> Dict[str, str]:
        return {
            "01_incident_summary.txt": self._build_incident_summary_file(
                generated_at=generated_at,
                user_location=user_location,
                incident_status=incident_status,
                scam_status=scam_status,
                scam_type=scam_type,
                incident_summary=incident_summary,
                additional_details=additional_details,
                money_lost=money_lost,
                money_lost_amounts=money_lost_amounts,
                payment_methods=payment_methods,
                artifacts=artifacts,
                timeline_markers=timeline_markers,
            ),
            "02_evidence_summary.txt": self._build_evidence_summary_file(
                artifacts=artifacts,
                money_lost=money_lost,
                money_lost_amounts=money_lost_amounts,
                payment_methods=payment_methods,
                timeline_markers=timeline_markers,
            ),
            "03_conversation_transcript.txt": self._build_transcript_file(
                transcript=transcript,
            ),
            "04_recovery_checklist.txt": self._build_recovery_checklist_file(
                recovery_checklist=recovery_checklist,
            ),
        }

    def _build_incident_summary_file(
        self,
        generated_at: str,
        user_location: str,
        incident_status: str,
        scam_status: str,
        scam_type: str,
        incident_summary: str,
        additional_details: str,
        money_lost: bool,
        money_lost_amounts: List[str],
        payment_methods: List[str],
        artifacts: Dict[str, List[str]],
        timeline_markers: Dict[str, Any],
    ) -> str:
        return f"""FAUST INCIDENT SUMMARY

Generated at:
{generated_at}

Location / jurisdiction:
{user_location.strip() if user_location else "Not provided"}

Incident status:
{incident_status}

Scam status assessed by Faust:
{scam_status}

Suspected scam type:
{scam_type}

First flagged by Faust:
{self._format_turn_marker(timeline_markers.get("scam_first_flagged_turn"))}

Flagging reason:
{timeline_markers.get("scam_first_flagged_reason") or "N/A"}

Possible user victimization:
{self._format_turn_marker(timeline_markers.get("possible_victimization_turn"), fallback="Not indicated in the available conversation")}

Financial loss:
{"Yes" if money_lost else "No or not confirmed"}

Money amount(s):
{self._format_list_for_report(money_lost_amounts)}

Payment method(s):
{self._format_list_for_report(payment_methods)}

Claimed brands / identities:
{self._format_list_for_report(artifacts.get("claimed_brands", []))}

Incident summary:
{incident_summary if incident_summary else "No incident summary available."}

Additional details from user:
{additional_details.strip() if additional_details else "None provided"}
""".strip()

    def _build_evidence_summary_file(
        self,
        artifacts: Dict[str, List[str]],
        money_lost: bool,
        money_lost_amounts: List[str],
        payment_methods: List[str],
        timeline_markers: Dict[str, Any],
    ) -> str:
        return f"""FAUST EVIDENCE SUMMARY

First flagged by Faust:
{self._format_turn_marker(timeline_markers.get("scam_first_flagged_turn"))}

Possible user victimization:
{self._format_turn_marker(timeline_markers.get("possible_victimization_turn"), fallback="Not indicated in the available conversation")}

Financial loss:
{"Yes" if money_lost else "No or not confirmed"}

Money amount(s):
{self._format_list_for_report(money_lost_amounts)}

Payment method(s):
{self._format_list_for_report(payment_methods)}

URLs:
{self._format_list_for_report(artifacts.get("urls", []))}

Phone numbers:
{self._format_list_for_report(artifacts.get("phone_numbers", []))}

Emails:
{self._format_list_for_report(artifacts.get("emails", []))}

Claimed brands / identities:
{self._format_list_for_report(artifacts.get("claimed_brands", []))}

Verification notes:
{self._format_list_for_report(artifacts.get("verification_notes", []))}
""".strip()

    def _build_transcript_file(self, transcript: str) -> str:
        return f"""FAUST CONVERSATION TRANSCRIPT

{transcript}
""".strip()

    def _build_recovery_checklist_file(
        self,
        recovery_checklist: List[str],
    ) -> str:
        return f"""FAUST RECOVERY CHECKLIST

{self._format_list_for_report(recovery_checklist)}
""".strip()

    # ------------------------------------------------------------------
    # Fallback copy-paste report
    # ------------------------------------------------------------------

    def _build_copy_paste_report(
        self,
        user_location: str,
        incident_status: str,
        scam_status: str,
        scam_type: str,
        incident_summary: str,
        additional_details: str,
        artifacts: Dict[str, List[str]],
        money_lost: bool,
        money_lost_amounts: List[str],
        payment_methods: List[str],
        transcript: str,
        timeline_markers: Dict[str, Any],
    ) -> str:
        return f"""SCAM / SUSPICIOUS INCIDENT REPORT

Location / jurisdiction:
{user_location.strip() if user_location else "Not provided"}

Incident status:
{incident_status}

Scam status assessed by Faust:
{scam_status}

Suspected scam type:
{scam_type}

First flagged by Faust:
{self._format_turn_marker(timeline_markers.get("scam_first_flagged_turn"))}

Possible user victimization:
{self._format_turn_marker(timeline_markers.get("possible_victimization_turn"), fallback="Not indicated in the available conversation")}

Incident summary:
{incident_summary}

Additional details from user:
{additional_details.strip() if additional_details else "None provided"}

Financial loss:
Money lost: {"Yes" if money_lost else "No or not confirmed"}
Amount(s):
{self._format_list_for_report(money_lost_amounts)}
Payment method(s):
{self._format_list_for_report(payment_methods)}

Evidence identified from Faust state:
URLs:
{self._format_list_for_report(artifacts.get("urls", []))}

Phone numbers:
{self._format_list_for_report(artifacts.get("phone_numbers", []))}

Emails:
{self._format_list_for_report(artifacts.get("emails", []))}

Claimed brands / identities:
{self._format_list_for_report(artifacts.get("claimed_brands", []))}

Verification notes:
{self._format_list_for_report(artifacts.get("verification_notes", []))}

Conversation transcript:
{transcript}
""".strip()

    def _format_list_for_report(self, values: List[str]) -> str:
        if not values:
            return "- None identified"

        return "\n".join(f"- {value}" for value in values)


    def _format_turn_marker(
        self,
        value: Any,
        fallback: str = "Not identified in the available conversation",
    ) -> str:
        """
        Format a timeline marker for user-facing reports.

        Examples:
        - 5 -> "Turn 5"
        - None -> fallback
        - invalid value -> fallback
        """

        if isinstance(value, bool):
            return fallback

        turn = self._safe_int(value)

        if turn is None or turn < 1:
            return fallback

        return f"Turn {turn}"
