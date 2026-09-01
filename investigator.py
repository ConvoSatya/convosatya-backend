import json
from typing import Any, Dict, List, Optional

from llm_client import llm_chat


class ConversationInvestigator:
    def __init__(
        self,
        initial_chunk_size: int = 3,
        default_chunk_size: int = 5,
        max_retries: int = 3
    ):
        self.initial_chunk_size = initial_chunk_size
        self.default_chunk_size = default_chunk_size
        self.max_retries = max_retries

    def _llm_chat(
        self, messages: List[Dict[str, str]], *, json_mode: bool = False
    ) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="INVESTIGATOR_MODEL",
        )

    def _format_messages(self, messages: List[Dict[str, Any]]) -> str:
        lines = []
        for msg in messages:
            turn = msg.get("turn", "")
            speaker = msg.get("speaker", "Unknown")
            text = str(msg.get("text", "")).strip()
            lines.append(f"Turn {turn} | {speaker}: {text}")
        return "\n".join(lines)

    def _parse_bool(self, value: Any) -> bool:
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in {"true", "1", "yes", "y"}

    def _parse_investigator_output(self, raw_text: str) -> Optional[Dict[str, Any]]:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return None

        if not isinstance(parsed, dict):
            return None

        claimed_identity = parsed.get("claimed_identity", "N/A")
        inferred_identity = parsed.get("inferred_identity", "N/A")
        conversation_summary = parsed.get("conversation_summary", "")
        threat_level = parsed.get("threat_level", "none")
        scam_status = parsed.get("scam_status", "unclear")
        money_lost = self._parse_bool(parsed.get("money_lost", False))
        money_lost_amounts = parsed.get("money_lost_amounts", [])
        payment_methods = parsed.get("payment_methods", [])

        if claimed_identity in [None, ""]:
            claimed_identity = "N/A"
        else:
            claimed_identity = str(claimed_identity).strip()

        if inferred_identity in [None, ""]:
            inferred_identity = "N/A"
        else:
            inferred_identity = str(inferred_identity).strip()

        if conversation_summary is None:
            conversation_summary = ""
        conversation_summary = str(conversation_summary).strip()

        threat_level = str(threat_level).strip().lower()
        if threat_level not in {"none", "low", "medium", "high"}:
            threat_level = "none"

        scam_status = str(scam_status).strip().lower()
        if scam_status not in {"not_scammed", "at_risk", "victim", "unclear"}:
            scam_status = "unclear"

        if not isinstance(money_lost_amounts, list):
            money_lost_amounts = []

        money_lost_amounts = [
            str(amount).strip() for amount in money_lost_amounts if str(amount).strip()
        ]

        if not isinstance(payment_methods, list):
            payment_methods = []

        payment_methods = [
            str(method).strip() for method in payment_methods if str(method).strip()
        ]

        return {
            "claimed_identity": claimed_identity,
            "inferred_identity": inferred_identity,
            "conversation_summary": conversation_summary,
            "threat_level": threat_level,
            "scam_status": scam_status,
            "money_lost": money_lost,
            "money_lost_amounts": money_lost_amounts,
            "payment_methods": payment_methods,
        }

    def _empty_summary(self) -> Dict[str, Any]:
        return {
            "claimed_identity": "N/A",
            "inferred_identity": "N/A",
            "conversation_summary": "",
            "threat_level": "none",
            "scam_status": "unclear",
            "money_lost": False,
            "money_lost_amounts": [],
            "payment_methods": [],
        }

    def _get_structured_output(
        self,
        messages: List[Dict[str, str]],
    ) -> Dict[str, Any]:
        raw = self._llm_chat(messages, json_mode=True)
        parsed = self._parse_investigator_output(raw)

        if parsed is not None:
            return parsed

        for _ in range(self.max_retries):
            repair_messages = messages + [
                {
                    "role": "user",
                    "content": (
                        "Your previous response was not valid JSON. "
                        "Return ONLY valid JSON with exactly these keys: "
                        "claimed_identity, inferred_identity, conversation_summary, threat_level, "
                        "scam_status, money_lost, money_lost_amounts, payment_methods. "
                        'threat_level must be one of: "none", "low", "medium", "high". '
                        'scam_status must be one of: "not_scammed", "at_risk", "victim", "unclear". '
                        "money_lost must be true or false. money_lost_amounts and payment_methods must be lists. "
                        "Do not include markdown, code fences, comments, or any extra text."
                    ),
                }
            ]
            raw = self._llm_chat(repair_messages, json_mode=True)
            parsed = self._parse_investigator_output(raw)
            if parsed is not None:
                return parsed

        return self._empty_summary()

    def _messages_needed_for_next_run(self, state: Optional[Dict[str, Any]]) -> int:
        if not state or not state.get("summary"):
            return self.initial_chunk_size

        threat_level = state["summary"].get("threat_level", "none")

        if threat_level == "high":
            return 1
        if threat_level == "medium":
            return 2
        if threat_level == "low":
            return 3
        return self.default_chunk_size

    def should_investigate(
        self,
        total_messages: int,
        last_investigated_count: int,
        state: Optional[Dict[str, Any]] = None,
    ) -> bool:
        new_messages = total_messages - last_investigated_count
        needed = self._messages_needed_for_next_run(state)
        return new_messages >= needed

    def create_initial_summary(
        self, first_chunk: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        transcript = self._format_messages(first_chunk)

        prompt = f"""
I want you to act as a conversation investigator for possible scams. You will be provided with the first chunk of a conversation between two individuals. The individuals are labeled as "User" and "Other Person", and you do not have prior information about "Other Person" since you are not provided with contact access or external data.

Analyze only the conversation text you are given.

After the analysis, provide the following in JSON format:
1. claimed_identity: What "Other Person" explicitly claims to be, if any (e.g. "bank representative", "tech support", "family member"). Use "N/A" if no clear claim is made.
2. inferred_identity: Based on the conversation, what "Other Person" appears likely to be or what role they seem to be playing. Use "N/A" if unclear.
3. conversation_summary: A concise summary of the conversation so far, especially focusing on suspicious, manipulative, urgent, financial, impersonation, or credential-related elements.
4. threat_level: "none", "low", "medium", or "high". Keep in mind that this application will be used by vulnerable individuals, therefore, if there is any suspicion at all, even if it is just a small red flag, it is better to err on the side of caution and assign a higher threat level.
5. scam_status: "not_scammed", "at_risk", "victim", or "unclear". Use "victim" only when there is strong evidence that the user already lost money, shared credentials/OTP/sensitive identity data, installed a harmful app, or otherwise suffered harm. Use "at_risk" when the user is being targeted but no harm is confirmed.
6. money_lost: true only when the conversation strongly indicates the user already sent money, paid fees, bought gift cards, transferred crypto, made a deposit, or otherwise suffered financial loss. If financial loss is not clearly confirmed, use false.
7. money_lost_amounts: a list of exact money amounts that the user appears to have actually lost or sent. Do not include promised rewards, fake profits, requested future payments, or amounts that were only mentioned by the scammer unless the user actually paid/sent them.
8. payment_methods: a list of payment methods used or likely used by the user, such as "gift card", "crypto", "Zelle", "bank transfer", "credit card", "debit card", "Cash App", "Venmo", "PayPal", "wire transfer", or "unknown". Use an empty list if unclear.

Return ONLY valid JSON. Do not include markdown or explanations.

Conversation:
{transcript}
""".strip()

        messages = [
            {
                "role": "system",
                "content": "You are a careful conversation investigator. Return only valid JSON.",
            },
            {"role": "user", "content": prompt},
        ]

        return self._get_structured_output(messages)

    def update_summary(
        self,
        previous_summary: Dict[str, Any],
        new_chunk: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        transcript = self._format_messages(new_chunk)
        previous_summary_json = json.dumps(
            previous_summary, ensure_ascii=False, indent=2
        )

        prompt = f"""
I want you to act as a conversation investigator for possible scams. You will be provided with the existing structured conversation summary and the next chunk of new conversation messages between two individuals. The individuals are labeled as "User" and "Other Person", and you do not have prior information about "Other Person" since you are not provided with contact access or external data.

Update the structured summary so it reflects the full conversation so far.

Analyze only the previous summary and the new messages you are given.

After the analysis, provide the following in JSON format:
1. claimed_identity: What "Other Person" explicitly claims to be, if any (e.g. "bank representative", "tech support", "family member"). Use "N/A" if no clear claim is made.
2. inferred_identity: Based on the full conversation so far, what "Other Person" appears likely to be or what role they seem to be playing. Use "N/A" if unclear.
3. conversation_summary: A concise updated summary of the full conversation so far, especially focusing on suspicious, manipulative, urgent, financial, impersonation, or credential-related elements.
4. threat_level: "none", "low", "medium", or "high". Keep in mind that this application will be used by vulnerable individuals, therefore, if there is any suspicion at all, even if it is just a small red flag, it is better to err on the side of caution and assign a higher threat level.
5. scam_status: "not_scammed", "at_risk", "victim", or "unclear". Use "victim" only when there is strong evidence that the user already lost money, shared credentials/OTP/sensitive identity data, installed a harmful app, or otherwise suffered harm. Use "at_risk" when the user is being targeted but no harm is confirmed.
6. money_lost: true only when the conversation strongly indicates the user already sent money, paid fees, bought gift cards, transferred crypto, made a deposit, or otherwise suffered financial loss. If financial loss is not clearly confirmed, use false.
7. money_lost_amounts: a list of exact money amounts that the user appears to have actually lost or sent. Do not include promised rewards, fake profits, requested future payments, or amounts that were only mentioned by the scammer unless the user actually paid/sent them.
8. payment_methods: a list of payment methods used or likely used by the user, such as "gift card", "crypto", "Zelle", "bank transfer", "credit card", "debit card", "Cash App", "Venmo", "PayPal", "wire transfer", or "unknown". Use an empty list if unclear.

Return ONLY valid JSON. Do not include markdown or explanations.

Previous summary:
{previous_summary_json}

New messages:
{transcript}
""".strip()

        messages = [
            {
                "role": "system",
                "content": "You are a careful conversation investigator. Return only valid JSON.",
            },
            {"role": "user", "content": prompt},
        ]

        return self._get_structured_output(messages)

    def investigate(
        self,
        messages: List[Dict[str, Any]],
        state: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if state is None:
            state = {
                "summary": None,
                "last_investigated_count": 0,
                "investigation_runs": 0,
            }

        total_messages = len(messages)
        last_count = state.get("last_investigated_count", 0)

        if not self.should_investigate(total_messages, last_count, state):
            return state

        messages_needed = self._messages_needed_for_next_run(state)
        chunk = messages[last_count : last_count + messages_needed]

        if not state.get("summary"):
            summary = self.create_initial_summary(chunk)
        else:
            summary = self.update_summary(state["summary"], chunk)

        state["summary"] = summary
        state["last_investigated_count"] = last_count + len(chunk)
        state["investigation_runs"] = state.get("investigation_runs", 0) + 1

        return state