import json
import time
from typing import Dict, List, Optional

from llm_client import llm_chat


class ArtifactTrigger:
    def __init__(self, max_retries: int = 3):
        self.max_retries = max_retries

    def _llm_chat(
        self, messages: List[Dict[str, str]], *, json_mode: bool = False
    ) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="ARTIFACT_TRIGGER_MODEL",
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

    def _normalize_result(self, parsed: Dict) -> Dict:
        def as_bool(v) -> bool:
            if isinstance(v, bool):
                return v
            s = str(v).strip().lower()
            return s in {"true", "t", "1", "yes", "y"}

        has_url_signal = as_bool(parsed.get("has_url_signal", False))
        has_phone_signal = as_bool(parsed.get("has_phone_signal", False))
        has_email_signal = as_bool(parsed.get("has_email_signal", False))

        reason = str(parsed.get("reason", "") or "").strip()
        if not reason:
            reason = "no_stage2_verifiable_artifact_detected"

        should_trigger = has_url_signal or has_phone_signal or has_email_signal

        return {
            "should_trigger": should_trigger,
            "has_url_signal": has_url_signal,
            "has_phone_signal": has_phone_signal,
            "has_email_signal": has_email_signal,
            "reason": reason,
        }

    def _empty_result(
        self, reason: str = "no_stage2_verifiable_artifact_detected"
    ) -> Dict:
        return {
            "should_trigger": False,
            "has_url_signal": False,
            "has_phone_signal": False,
            "has_email_signal": False,
            "reason": reason,
        }

    def _get_prompt(self) -> str:
        return """I want you to act as a strict detector for artifacts in a message.

You must decide whether this message contains any of the following artifacts:
1. URL-like content:
   - a normal URL
   - a shortened link
   - an obfuscated or malformed link
   - a destination written in human form such as "paypal dot com", "h t t p s ...", or similar

2. Phone-like contact content:
   - a phone number or shortcode intended for contacting the sender / other person in the SMS
   - do NOT count unrelated third-party phone numbers or the receiver's own phone numbers

3. Email-like contact content:
   - an email intended for contacting the sender / other person in the SMS
   - do NOT count unrelated third-party emails or the receiver's own email

Important exclusions:
- Social media handles, usernames, or off-platform account names alone are NOT verifiable artifacts.
- Examples that should NOT trigger by themselves:
  - Telegram handles
  - Instagram usernames
  - Discord usernames
  - WhatsApp usernames
  - social media account names without a verifiable URL, phone number, or email
- Those may be suspicious conversationally, but they should NOT trigger the next stage.

Important rules:
- This is only about whether extractor/verifier should run next.
- Be conservative but useful.
- Return ONLY valid JSON.

Output schema:
{
  "has_url_signal": true or false,
  "has_phone_signal": true or false,
  "has_email_signal": true or false,
  "reason": "short reason"
}"""

    def detect(self, message: Dict) -> Dict:
        speaker = str(message.get("speaker", "")).strip()
        text = str(message.get("text", "")).strip()

        if speaker != "Other Person":
            return self._empty_result("speaker_is_not_other_person")

        if not text:
            return self._empty_result("empty_message")

        prompt = self._get_prompt() + f"\n\nMessage:\n{text}"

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
                    "has_url_signal",
                    "has_phone_signal",
                    "has_email_signal",
                    "reason",
                }

                if not required_keys.issubset(parsed.keys()):
                    missing = sorted(list(required_keys - set(parsed.keys())))
                    raise KeyError(f"Missing keys in artifact trigger JSON: {missing}")

                return self._normalize_result(parsed)

            except Exception as e:
                last_err = e
                continue

        print(
            f"Artifact trigger detection failed after retries. Last error: {last_err}"
        )
        return self._empty_result("artifact_trigger_failed")
