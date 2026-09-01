from __future__ import annotations

import base64
import mimetypes
import os
from typing import Dict, List, Optional

import requests
from dotenv import load_dotenv

load_dotenv()


def _get_env_value(name: Optional[str], default: str = "") -> str:
    if not name:
        return default
    return os.getenv(name, default).strip()


def _is_gpt_5_1(model: str) -> bool:
    return model.startswith("gpt-5.1")


def _is_gpt_5_family(model: str) -> bool:
    return model.startswith("gpt-5")


def llm_chat(
    messages: List[Dict],
    *,
    json_mode: bool = False,
    temperature: float = 0,
    timeout: int = 300,
    model: Optional[str] = None,
    model_env: Optional[str] = None,
) -> str:
    """
    Shared text LLM entry point.

    LLM_PROVIDER=ollama:
        Use Ollama only.

    LLM_PROVIDER=openai:
        Use OpenAI only.

    LLM_PROVIDER=auto:
        Try Ollama first. If Ollama fails, fall back to OpenAI.

    Generic model_env examples:
        model_env="EXTRACTOR_MODEL"
        model_env="INVESTIGATOR_MODEL"

    These map automatically to:
        OLLAMA_EXTRACTOR_MODEL / OPENAI_EXTRACTOR_MODEL
        OLLAMA_INVESTIGATOR_MODEL / OPENAI_INVESTIGATOR_MODEL
    """

    provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()

    if provider == "openai":
        return _openai_chat(
            messages=messages,
            json_mode=json_mode,
            temperature=temperature,
            timeout=timeout,
            model=model,
            model_env=model_env,
        )

    if provider == "ollama":
        return _ollama_chat(
            messages=messages,
            json_mode=json_mode,
            temperature=temperature,
            timeout=timeout,
            model=model,
            model_env=model_env,
        )

    if provider == "auto":
        try:
            return _ollama_chat(
                messages=messages,
                json_mode=json_mode,
                temperature=temperature,
                timeout=timeout,
                model=model,
                model_env=model_env,
            )
        except Exception as ollama_error:
            print(
                "[llm_client] Ollama failed; falling back to OpenAI. "
                f"Reason: {ollama_error}"
            )

            return _openai_chat(
                messages=messages,
                json_mode=json_mode,
                temperature=temperature,
                timeout=timeout,
                model=model,
                model_env=model_env,
            )

    raise RuntimeError(
        f"Unsupported LLM_PROVIDER={provider!r}. Use 'ollama', 'openai', or 'auto'."
    )


def vision_chat(
    prompt: str,
    image_path: str,
    *,
    json_mode: bool = False,
    temperature: float = 0,
    timeout: int = 300,
    model: Optional[str] = None,
    model_env: Optional[str] = None,
) -> str:
    """
    Shared vision LLM entry point.

    LLM_PROVIDER=ollama:
        Use Ollama vision only.

    LLM_PROVIDER=openai:
        Use OpenAI vision only.

    LLM_PROVIDER=auto:
        Try Ollama vision first. If Ollama fails, fall back to OpenAI vision.
    """

    provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()

    if provider == "openai":
        return _openai_vision_chat(
            prompt=prompt,
            image_path=image_path,
            json_mode=json_mode,
            temperature=temperature,
            timeout=timeout,
            model=model,
            model_env=model_env,
        )

    if provider == "ollama":
        return _ollama_vision_chat(
            prompt=prompt,
            image_path=image_path,
            timeout=timeout,
            model=model,
            model_env=model_env,
        )

    if provider == "auto":
        try:
            return _ollama_vision_chat(
                prompt=prompt,
                image_path=image_path,
                timeout=timeout,
                model=model,
                model_env=model_env,
            )
        except Exception as ollama_error:
            print(
                "[llm_client] Ollama vision failed; falling back to OpenAI vision. "
                f"Reason: {ollama_error}"
            )

            return _openai_vision_chat(
                prompt=prompt,
                image_path=image_path,
                json_mode=json_mode,
                temperature=temperature,
                timeout=timeout,
                model=model,
                model_env=model_env,
            )

    raise RuntimeError(
        f"Unsupported LLM_PROVIDER={provider!r}. Use 'ollama', 'openai', or 'auto'."
    )


def _ollama_endpoint() -> str:
    from config import ollama_base_url

    base = ollama_base_url.rstrip("/")

    if base.endswith("/api"):
        return f"{base}/chat"

    return f"{base}/api/chat"


def _ollama_headers() -> Dict[str, str]:
    headers = {"Content-Type": "application/json"}

    # Needed only if using Ollama's direct cloud API:
    # OLLAMA_BASE_URL=https://ollama.com/api
    # OLLAMA_API_KEY=...
    ollama_api_key = os.getenv("OLLAMA_API_KEY", "").strip()
    if ollama_api_key:
        headers["Authorization"] = f"Bearer {ollama_api_key}"

    return headers


def _resolve_ollama_model(
    *,
    model: Optional[str],
    model_env: Optional[str],
) -> str:
    from config import ollama_model

    if model:
        return model

    if model_env:
        # Generic style:
        # EXTRACTOR_MODEL -> OLLAMA_EXTRACTOR_MODEL
        if not model_env.startswith("OLLAMA_") and not model_env.startswith("OPENAI_"):
            value = os.getenv(f"OLLAMA_{model_env}", "").strip()
            if value:
                return value

        # Backward-compatible style:
        # OPENAI_EXTRACTOR_MODEL -> OLLAMA_EXTRACTOR_MODEL
        if model_env.startswith("OPENAI_"):
            value = os.getenv(model_env.replace("OPENAI_", "OLLAMA_", 1), "").strip()
            if value:
                return value

        # Direct Ollama style:
        # OLLAMA_EXTRACTOR_MODEL
        if model_env.startswith("OLLAMA_"):
            value = os.getenv(model_env, "").strip()
            if value:
                return value

    return os.getenv("OLLAMA_MODEL", ollama_model).strip()


def _resolve_openai_model(
    *,
    model: Optional[str],
    model_env: Optional[str],
) -> str:
    default_model = os.getenv("OPENAI_MODEL", "gpt-5-mini").strip()

    if model:
        return model

    if model_env:
        # Generic style:
        # EXTRACTOR_MODEL -> OPENAI_EXTRACTOR_MODEL
        if not model_env.startswith("OPENAI_") and not model_env.startswith("OLLAMA_"):
            value = os.getenv(f"OPENAI_{model_env}", "").strip()
            if value:
                return value

        # Direct OpenAI style:
        # OPENAI_EXTRACTOR_MODEL
        if model_env.startswith("OPENAI_"):
            value = os.getenv(model_env, "").strip()
            if value:
                return value

        # Backward-compatible style:
        # OLLAMA_EXTRACTOR_MODEL -> OPENAI_EXTRACTOR_MODEL
        if model_env.startswith("OLLAMA_"):
            value = os.getenv(model_env.replace("OLLAMA_", "OPENAI_", 1), "").strip()
            if value:
                return value

    return default_model


def _ollama_chat(
    messages: List[Dict],
    *,
    json_mode: bool,
    temperature: float,
    timeout: int,
    model: Optional[str],
    model_env: Optional[str],
) -> str:
    selected_model = _resolve_ollama_model(model=model, model_env=model_env)

    payload = {
        "model": selected_model,
        "messages": messages,
        "stream": False,
        "think": False,
        "options": {"temperature": temperature},
    }

    if json_mode:
        payload["format"] = "json"

    response = requests.post(
        _ollama_endpoint(),
        headers=_ollama_headers(),
        json=payload,
        timeout=timeout,
    )

    if not response.ok:
        raise RuntimeError(
            f"Ollama request failed: {response.status_code} {response.text}"
        )

    data = response.json()
    content = (data.get("message") or {}).get("content", "")
    content = (content or "").strip()

    if not content:
        raise RuntimeError("Ollama returned empty message.content")

    return content


def _ollama_vision_chat(
    *,
    prompt: str,
    image_path: str,
    timeout: int,
    model: Optional[str],
    model_env: Optional[str],
) -> str:
    from config import vision_model

    selected_model = (
        model
        or _resolve_ollama_model(model=None, model_env=model_env)
        or os.getenv("OLLAMA_VISION_MODEL", vision_model).strip()
    )

    # If generic VISION_MODEL is used and no provider-specific model exists,
    # fall back to config.vision_model.
    if model_env and model_env == "VISION_MODEL":
        selected_model = os.getenv("OLLAMA_VISION_MODEL", vision_model).strip()

    with open(image_path, "rb") as f:
        img_b64 = base64.b64encode(f.read()).decode("utf-8")

    payload = {
        "model": selected_model,
        "messages": [
            {
                "role": "user",
                "content": prompt,
                "images": [img_b64],
            }
        ],
        "stream": False,
    }

    response = requests.post(
        _ollama_endpoint(),
        headers=_ollama_headers(),
        json=payload,
        timeout=timeout,
    )

    if not response.ok:
        raise RuntimeError(
            f"Ollama vision request failed: {response.status_code} {response.text}"
        )

    data = response.json()
    content = (data.get("message") or {}).get("content", "")
    content = (content or "").strip()

    if not content:
        raise RuntimeError("Ollama vision returned empty message.content")

    return content


def _openai_payload_base(
    *,
    selected_model: str,
    messages: List[Dict],
    json_mode: bool,
    temperature: float,
) -> Dict:
    payload = {
        "model": selected_model,
        "messages": messages,
    }

    # GPT-5.1 supports temperature only with reasoning_effort="none".
    # This avoids 400 errors from unsupported parameters.
    if _is_gpt_5_1(selected_model):
        payload["reasoning_effort"] = "none"
        payload["temperature"] = temperature

    # Other GPT-5 family models can reject temperature depending on mode.
    elif _is_gpt_5_family(selected_model):
        payload["reasoning_effort"] = "minimal"

    # GPT-4.1 / GPT-4.1-mini and older chat models support temperature normally.
    else:
        payload["temperature"] = temperature

    if json_mode:
        payload["response_format"] = {"type": "json_object"}

    return payload


def _openai_chat(
    messages: List[Dict],
    *,
    json_mode: bool,
    temperature: float,
    timeout: int,
    model: Optional[str],
    model_env: Optional[str],
) -> str:
    api_key = os.getenv("OPENAI_API_KEY", "").strip()

    if not api_key:
        raise RuntimeError("Missing OPENAI_API_KEY")

    selected_model = _resolve_openai_model(model=model, model_env=model_env)

    payload = _openai_payload_base(
        selected_model=selected_model,
        messages=messages,
        json_mode=json_mode,
        temperature=temperature,
    )

    response = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        json=payload,
        timeout=timeout,
    )

    if not response.ok:
        raise RuntimeError(
            f"OpenAI request failed: {response.status_code} {response.text}"
        )

    data = response.json()
    content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
    content = (content or "").strip()

    if not content:
        raise RuntimeError("OpenAI returned empty message.content")

    return content


def _openai_vision_chat(
    *,
    prompt: str,
    image_path: str,
    json_mode: bool,
    temperature: float,
    timeout: int,
    model: Optional[str],
    model_env: Optional[str],
) -> str:
    api_key = os.getenv("OPENAI_API_KEY", "").strip()

    if not api_key:
        raise RuntimeError("Missing OPENAI_API_KEY")

    selected_model = (
        model
        or _resolve_openai_model(model=None, model_env=model_env)
        or os.getenv(
            "OPENAI_VISION_MODEL", os.getenv("OPENAI_MODEL", "gpt-5.1")
        ).strip()
    )

    # If generic VISION_MODEL is used and no provider-specific model exists,
    # use OPENAI_VISION_MODEL / OPENAI_MODEL fallback.
    if model_env and model_env == "VISION_MODEL":
        selected_model = os.getenv(
            "OPENAI_VISION_MODEL",
            os.getenv("OPENAI_MODEL", "gpt-5.1"),
        ).strip()

    mime_type = mimetypes.guess_type(image_path)[0] or "image/png"

    with open(image_path, "rb") as f:
        img_b64 = base64.b64encode(f.read()).decode("utf-8")

    messages = [
        {
            "role": "user",
            "content": [
                {
                    "type": "text",
                    "text": prompt,
                },
                {
                    "type": "image_url",
                    "image_url": {
                        "url": f"data:{mime_type};base64,{img_b64}",
                    },
                },
            ],
        }
    ]

    payload = _openai_payload_base(
        selected_model=selected_model,
        messages=messages,
        json_mode=json_mode,
        temperature=temperature,
    )

    response = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        json=payload,
        timeout=timeout,
    )

    if not response.ok:
        raise RuntimeError(
            f"OpenAI vision request failed: {response.status_code} {response.text}"
        )

    data = response.json()
    content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
    content = (content or "").strip()

    if not content:
        raise RuntimeError("OpenAI vision returned empty message.content")

    return content