import requests
from typing import Dict, List

from config import ollama_base_url, ollama_model
from llm_client import llm_chat

class AdviceGenerator:
    def __init__(self):
        self.ollama_base_url = ollama_base_url
        self.ollama_model = ollama_model

    def _llm_chat(self, messages: List[Dict], *, json_mode: bool) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="ADVICE_MODEL",
        )

    def _get_user_friendly_prompt(self, language: str) -> str:
        return f"""Based on the detailed analysis, I want you to create a simple and easy-to-understand response to tell the user whether the text message is a phishing attempt or a legitimate message. Use plain language and avoid technical terms like URL or HTTP headers. Explain your conclusion in 3 sentences, focusing on whether the message seems suspicious or safe. Provide a simple reason to support your conclusion, including clear evidence such as a suspicious website link or an urgent tone in the message. The response should be reassuring and concise, easy for anyone to understand.
    
        Write the response in {language}.
    """

    def generate(
        self,
        sms_message: str,
        detection_result: Dict,
        language: str = "English",
    ) -> str:
        prompt = (
            self._get_user_friendly_prompt(language)
            + f"\nThe SMS message: {sms_message}\nThe analysis result: {detection_result}"
        )

        messages = [
            {"role": "user", "content": prompt},
        ]

        try:
            return self._llm_chat(messages, json_mode=False)
        except Exception:
            if language.strip().lower() == "english":
                return "Unable to generate user-friendly analysis."
            return (
                f"Unable to generate user-friendly analysis in {language}. "
                "Please try English."
            )
