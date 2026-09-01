import requests
from typing import Dict, List

from config import ollama_base_url, ollama_model
from llm_client import llm_chat

class ConversationAdviceGenerator:
    def __init__(self):
        self.ollama_base_url = ollama_base_url
        self.ollama_model = ollama_model

    def _llm_chat(self, messages: List[Dict], *, json_mode: bool) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="CONVERSATION_ADVICE_MODEL",
        )

    def _get_prompt(self, language: str) -> str:
        return f"""You are generating a user-friendly safety message for a conversation scam detection system.

Your job is to explain the situation to a normal user in simple, clear, non-technical language.

Requirements:
1. Write in {language}.
2. Clearly tell the user whether the conversation appears to be a scam.
3. Briefly explain why in an easy-to-understand way.
4. Give practical next-step advice.
5. Keep it concise, around 3 to 5 sentences.
6. Do not mention internal system components.
7. The tone should be calm, direct, and protective."""

    def generate(
        self,
        investigator_summary: Dict,
        conversation_detection_result: Dict,
        recent_messages_text: str,
        language: str = "English",
    ) -> str:
        prompt = (
            self._get_prompt(language)
            + f"\n\nInvestigator summary: {investigator_summary}"
            + f"\nConversation detection result: {conversation_detection_result}"
            + f"\nRecent messages:\n{recent_messages_text}"
        )

        messages = [
            {"role": "user", "content": prompt},
        ]

        try:
            return self._llm_chat(messages, json_mode=False)
        except Exception:
            return (
                "This conversation appears suspicious. "
                "Be careful about continuing the chat, do not share personal or financial information, "
                "and avoid clicking any links or contacting them through other channels."
            )
