import json
import re
import time
import requests
from typing import Dict, List, Optional

from config import ollama_base_url, ollama_model
from llm_client import llm_chat

class Extractor:
    def __init__(self):
        self.ollama_base_url = ollama_base_url
        self.ollama_model = ollama_model

    def _llm_chat(self, messages: List[Dict], *, json_mode: bool) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="EXTRACTOR_MODEL",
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
            match = re.search(r"\{.*\}", s, flags=re.DOTALL)
            if match:
                try:
                    return json.loads(match.group(0))
                except Exception:
                    return None
            return None

    def _fallback_extract_urls_brands(self, sms_message: str) -> Dict:
        candidates = re.findall(
            r"(https?://\S+|www\.\S+)", sms_message, flags=re.IGNORECASE
        )

        cleaned = []
        for url in candidates:
            url = url.strip().strip("\"',.;:)>]}")
            cleaned.append(url)

        if cleaned:
            return {
                "is_URL": True,
                "URLs": cleaned,
                "is_brand": False,
                "brands": "non",
                "phone_numbers": "non",
                "emails": "non",
            }

        return {
            "is_URL": False,
            "URLs": "non",
            "is_brand": False,
            "brands": "non",
            "phone_numbers": "non",
            "emails": "non",
        }

    def _normalize_extraction_result(self, parsed: Dict) -> Dict:
        def as_bool(v) -> bool:
            if isinstance(v, bool):
                return v
            s = str(v).strip().lower()
            if s in {"true", "t", "1", "yes", "y"}:
                return True
            if s in {"false", "f", "0", "no", "n"}:
                return False
            return False

        def norm_list_or_non(raw):
            if isinstance(raw, list):
                xs = [str(x).strip() for x in raw if str(x).strip()]
                return xs if xs else "non"
            if isinstance(raw, str):
                s = raw.strip()
                return "non" if s.lower() in {"", "non", "none", "null"} else [s]
            return "non"

        urls = norm_list_or_non(parsed.get("URLs", "non"))
        brands = norm_list_or_non(parsed.get("brands", "non"))
        phone_numbers = norm_list_or_non(parsed.get("phone_numbers", "non"))
        emails = norm_list_or_non(parsed.get("emails", "non"))

        is_url = (urls != "non") or as_bool(parsed.get("is_URL", False))
        is_brand = (brands != "non") or as_bool(parsed.get("is_brand", False))

        if urls == "non":
            is_url = False
        if brands == "non":
            is_brand = False

        return {
            "is_URL": is_url,
            "URLs": urls,
            "is_brand": is_brand,
            "brands": brands,
            "phone_numbers": phone_numbers,
            "emails": emails,
        }

    def _get_url_extraction_prompt(self) -> str:
        return """I want you to act as a strict information extractor. Extract any URLs, and brand names from the following SMS message. Also extract any phone numbers (e.g., 123-456-7890, 911 etc.) and emails that can be used to contact the sender. However, do not extract phone numbers and emails that are not meant for contacting the sender (e.g., contact of the receiver, or contact of a third party that is not the sender).
        Your output should be in json format and should not have any other output: 
        - is_URL: true or false
        - URLs: if no URL in SMS, answer non. If there are URLs, the response should be a list, each element is a URL extracted from the SMS. 
        - is_brand: true or false
        - brands: if no brand name in SMS, answer non. If there are brand names, the response should be a list, each element is a brand name extracted from the SMS. You can extract the brand name from the SMS content and the URL.
        - phone_numbers: If there are any numbers to contact the sender in the SMS, extract them. If none, output non. If present, output a list of phone numbers as strings. Format the number in a consistent way before outputting, e.g., 123-456-7890. For short codes, just output the digits, e.g., 911.
        - emails: If there are any emails to contact the sender in the SMS, extract them. If none, output non. If present, output a list of emails as strings."""

    def extract(self, sms_message: str) -> Dict:
        prompt = self._get_url_extraction_prompt() + "\n" + sms_message
        messages = [
            {
                "role": "system",
                "content": "Return ONLY valid JSON. No markdown, no extra text.",
            },
            {"role": "user", "content": prompt},
        ]

        required_keys = {
            "is_URL",
            "URLs",
            "is_brand",
            "brands",
            "phone_numbers",
            "emails",
        }

        backoffs = [0.0, 0.5, 1.0, 2.0]
        last_err = None

        for delay in backoffs:
            if delay:
                time.sleep(delay)

            try:
                content = self._llm_chat(messages, json_mode=True)
                content = self._clean_json_response(content)

                parsed = self._safe_json_load(content)
                if not isinstance(parsed, dict):
                    raise ValueError("LLM output is not a JSON object")

                if not required_keys.issubset(parsed.keys()):
                    missing = sorted(list(required_keys - set(parsed.keys())))
                    raise KeyError(f"Missing keys in extraction JSON: {missing}")

                return self._normalize_extraction_result(parsed)

            except Exception as e:
                last_err = e
                continue

        fallback = self._fallback_extract_urls_brands(sms_message)
        print(
            f"URL/brand extraction failed after retries. Using fallback. Last error: {last_err}"
        )
        return fallback
