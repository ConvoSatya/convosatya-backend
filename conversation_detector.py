import json
import time
import requests
from typing import Any, Dict, List, Optional

from config import ollama_base_url, ollama_model
from llm_client import llm_chat

class ConversationDetector:
    def __init__(self, max_retries: int = 3):
        self.max_retries = max_retries
        self.ollama_base_url = ollama_base_url
        self.ollama_model = ollama_model

    def _llm_chat(self, messages: List[Dict], *, json_mode: bool) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="CONVERSATION_MODEL",
        )

    def _clean_json_response(self, content: str) -> str:
        content = content.replace("\n", "")
        content = content.replace("```json", "")
        content = content.replace("```", "")
        return content.strip()

    def _safe_json_load(self, s: str) -> Optional[Dict]:
        try:
            return json.loads(s)
        except Exception:
            import re

            match = re.search(r"\{.*\}", s, flags=re.DOTALL)
            if match:
                try:
                    return json.loads(match.group(0))
                except Exception:
                    return None
            return None

    def _normalize_result(self, parsed: Dict[str, Any]) -> Dict[str, Any]:
        is_scam = parsed.get("is_scam", False)
        if not isinstance(is_scam, bool):
            is_scam = str(is_scam).strip().lower() in {"true", "1", "yes", "y"}

        scam_type = str(parsed.get("scam_type", "unknown") or "").strip()
        if not scam_type:
            scam_type = "unknown"

        reasoning = str(parsed.get("reasoning", "") or "").strip()
        recommended_action = str(parsed.get("recommended_action", "") or "").strip()

        return {
            "is_scam": is_scam,
            "scam_type": scam_type,
            "reasoning": reasoning,
            "recommended_action": recommended_action,
        }

    def _empty_result(self) -> Dict[str, Any]:
        return {
            "is_scam": False,
            "scam_type": "unknown",
            "reasoning": "",
            "recommended_action": "",
        }

    def _format_recent_messages(
        self, messages: List[Dict[str, Any]], max_messages: int = 8
    ) -> str:
        recent = messages[-max_messages:]
        lines = []
        for msg in recent:
            turn = msg.get("turn", "")
            speaker = msg.get("speaker", "Unknown")
            text = str(msg.get("text", "")).strip()
            lines.append(f"Turn {turn} | {speaker}: {text}")
        return "\n".join(lines)

    def _compact_verification_history(
        self,
        verification_history: List[Dict[str, Any]],
        max_items: int = 5,
    ) -> List[Dict[str, Any]]:
        compact = []

        for item in verification_history[-max_items:]:
            vr = item.get("verification_result", {})

            compact_item = {
                "turn": item.get("turn"),
                "speaker": item.get("speaker"),
                "message_text": item.get("message_text", ""),
                "brand_contact_verification": vr.get(
                    "brand_contact_verification", "non"
                ),
            }

            urls = vr.get("URLs", "non")
            if isinstance(urls, dict):
                compact_urls = {}
                for idx, url_data in urls.items():
                    if not isinstance(url_data, dict):
                        continue
                    compact_urls[str(idx)] = {
                        "URL": url_data.get("URL", "non"),
                        "final_URL": url_data.get("final_URL", "non"),
                        "url_valid": url_data.get("url_valid", False),
                        "url_validity_reason": url_data.get(
                            "url_validity_reason", "non"
                        ),
                        "redirect_chain": url_data.get("redirect_chain", "non"),
                        "html_summary": url_data.get("html_summary", "non"),
                        "domain_info": url_data.get("domain_info", "non"),
                        "Image_content": url_data.get("Image_content", "non"),
                    }
                compact_item["URLs"] = compact_urls
            else:
                compact_item["URLs"] = "non"

            compact.append(compact_item)

        return compact

    def _build_prompt(self, state: Dict[str, Any]) -> str:
        messages = state.get("messages", [])
        investigator_state = state.get("investigator_state", {})
        verification_history = state.get("verification_history", [])
        artifact_events = state.get("artifact_events", [])

        investigator_summary = investigator_state.get("summary", None)
        recent_messages_text = self._format_recent_messages(messages, max_messages=8)
        compact_verification = self._compact_verification_history(
            verification_history,
            max_items=5,
        )

        recent_artifact_events = []
        for event in artifact_events[-5:]:
            recent_artifact_events.append(
                {
                    "turn": event.get("turn"),
                    "speaker": event.get("speaker"),
                    "trigger_result": event.get("trigger_result", {}),
                    "new_artifacts": event.get("new_artifacts", {}),
                }
            )

        prompt = f"""
I want you to act as a conversational scam detector. You are analyzing an ongoing conversation.

You will be given:
1. The investigator summary of the conversation so far
2. The most recent messages
3. Recent artifact-trigger events
4. Recent verification history

Your job is to decide the CURRENT conversation-level scam assessment.

Important rules:
1. Look at the overall conversation trajectory, not just one sentence.
2. Consider rapport-building, manipulation, impersonation, financial grooming, off-platform movement, suspicious links, suspicious contacts, and escalation patterns.
3. If verification history contains strong negative evidence against a contact or URL, weigh that heavily.
4. Social media handles alone are not verified evidence, but they may still be suspicious conversationally.
5. Return ONLY valid JSON.

Output schema:
{{
  "is_scam": true or false,
  "scam_type": "short label such as romance scam, investment scam, impersonation scam, phishing, unknown",
  "reasoning": "concise but clear explanation",
  "recommended_action": "what the user should do next right now"
}}

Investigator summary:
{json.dumps(investigator_summary, ensure_ascii=False, indent=2)}

Recent messages:
{recent_messages_text}

Recent artifact-trigger events:
{json.dumps(recent_artifact_events, ensure_ascii=False, indent=2)}

Recent verification history:
{json.dumps(compact_verification, ensure_ascii=False, indent=2)}
""".strip()

        return prompt

    def detect(self, state: Dict[str, Any]) -> Dict[str, Any]:
        prompt = self._build_prompt(state)

        messages = [
            {
                "role": "system",
                "content": "Return ONLY valid JSON. No markdown, no extra text.",
            },
            {"role": "user", "content": prompt},
        ]

        backoffs = [0.0, 0.5, 1.0, 2.0]
        last_err = None

        for delay in backoffs[: self.max_retries + 1]:
            if delay:
                time.sleep(delay)

            try:
                content = self._llm_chat(messages, json_mode=True)
                content = self._clean_json_response(content)

                parsed = self._safe_json_load(content)
                if not isinstance(parsed, dict):
                    raise ValueError("LLM output is not a JSON object")

                required_keys = {
                    "is_scam",
                    "scam_type",
                    "reasoning",
                    "recommended_action",
                }
                if not required_keys.issubset(parsed.keys()):
                    missing = sorted(list(required_keys - set(parsed.keys())))
                    raise KeyError(
                        f"Missing keys in conversation detector JSON: {missing}"
                    )

                return self._normalize_result(parsed)

            except Exception as e:
                last_err = e
                continue

        print(f"Conversation detector failed after retries. Last error: {last_err}")
        return self._empty_result()
