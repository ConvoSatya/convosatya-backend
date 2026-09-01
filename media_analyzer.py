from __future__ import annotations

import base64
import json
import os
import tempfile
from typing import Any, Dict, List, Optional

from llm_client import vision_chat, llm_chat


class MediaAnalyzer:
    """
    Converts image/video media into FAUST-compatible conversation turns.

    V1 design:
    - Image: analyze one image.
    - Video: frontend sends 3–4 sampled frames.
    - MediaAnalyzer does NOT decide scam/not-scam.
    - It only creates:
        1. media_content: factual visual summary
        2. extraction_result: URLs/phones/emails/brands found visually
        3. turn_text: caption + media summary + extracted artifacts
    """

    def analyze_media_base64(
        self,
        *,
        caption: str = "",
        speaker: str = "Other Person",
        media_kind: str = "image",
        filename: str = "uploaded_media.png",
        image_base64: str = "",
        frames_base64: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        media_kind = (media_kind or "image").strip().lower()

        if media_kind == "image":
            if not image_base64:
                raise ValueError("image_base64 is required for image analysis.")

            return self._analyze_single_image_base64(
                image_base64=image_base64,
                caption=caption,
                speaker=speaker,
                filename=filename,
            )

        if media_kind == "video":
            frames = frames_base64 or []
            if not frames:
                raise ValueError("frames_base64 is required for video analysis.")

            return self._analyze_video_frames_base64(
                frames_base64=frames,
                caption=caption,
                speaker=speaker,
                filename=filename,
            )

        raise ValueError('media_kind must be either "image" or "video".')

    # ------------------------------------------------------------------
    # Image analysis
    # ------------------------------------------------------------------

    def _analyze_single_image_base64(
        self,
        *,
        image_base64: str,
        caption: str,
        speaker: str,
        filename: str,
    ) -> Dict[str, Any]:
        image_bytes = self._decode_base64_image(image_base64)
        suffix = self._guess_suffix(filename)

        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(image_bytes)
            tmp_path = tmp.name

        try:
            frame_result = self._analyze_image_file(
                image_path=tmp_path,
                caption=caption,
                speaker=speaker,
                media_kind="image",
                filename=filename,
                frame_label="image",
            )

            media_content = self._normalize_media_content(
                frame_result.get("media_content", "")
            )

            extraction_result = self._normalize_extraction_result(
                frame_result.get("extraction_result", {})
            )

            turn_text = self._build_turn_text(
                caption=caption,
                media_content=media_content,
                media_kind="image",
                extraction_result=extraction_result,
            )

            return {
                "ok": True,
                "speaker": speaker,
                "media_kind": "image",
                "filename": filename,
                "caption": caption.strip(),
                "media_content": media_content,
                "extraction_result": extraction_result,
                "turn_text": turn_text,
                "frames_analyzed": 1,
            }

        finally:
            self._safe_remove(tmp_path)

    # ------------------------------------------------------------------
    # Video frame analysis
    # ------------------------------------------------------------------

    def _analyze_video_frames_base64(
        self,
        *,
        frames_base64: List[str],
        caption: str,
        speaker: str,
        filename: str,
    ) -> Dict[str, Any]:
        frame_results: List[Dict[str, Any]] = []
        temp_paths: List[str] = []

        try:
            for index, frame_b64 in enumerate(frames_base64[:4], start=1):
                image_bytes = self._decode_base64_image(frame_b64)

                with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tmp:
                    tmp.write(image_bytes)
                    tmp_path = tmp.name
                    temp_paths.append(tmp_path)

                frame_result = self._analyze_image_file(
                    image_path=tmp_path,
                    caption=caption,
                    speaker=speaker,
                    media_kind="video_frame",
                    filename=f"{filename}_frame_{index}.png",
                    frame_label=f"frame {index}",
                )

                frame_results.append(
                    {
                        "frame": index,
                        "media_content": self._normalize_media_content(
                            frame_result.get("media_content", "")
                        ),
                        "extraction_result": self._normalize_extraction_result(
                            frame_result.get("extraction_result", {})
                        ),
                    }
                )

            combined = self._combine_video_frame_results(
                frame_results=frame_results,
                caption=caption,
                speaker=speaker,
                filename=filename,
            )

            media_content = self._normalize_media_content(
                combined.get("media_content", "")
            )
            extraction_result = self._normalize_extraction_result(
                combined.get("extraction_result", {})
            )

            turn_text = self._build_turn_text(
                caption=caption,
                media_content=media_content,
                media_kind="video",
                extraction_result=extraction_result,
            )

            return {
                "ok": True,
                "speaker": speaker,
                "media_kind": "video",
                "filename": filename,
                "caption": caption.strip(),
                "media_content": media_content,
                "extraction_result": extraction_result,
                "turn_text": turn_text,
                "frames_analyzed": len(frame_results),
                "frame_summaries": frame_results,
                "video_analysis_note": (
                    "This video was analyzed using sampled frames, not every frame."
                ),
            }

        finally:
            for path in temp_paths:
                self._safe_remove(path)

    # ------------------------------------------------------------------
    # Vision calls
    # ------------------------------------------------------------------

    def _analyze_image_file(
        self,
        *,
        image_path: str,
        caption: str,
        speaker: str,
        media_kind: str,
        filename: str,
        frame_label: str,
    ) -> Dict[str, Any]:
        prompt = self._build_vision_prompt(
            caption=caption,
            speaker=speaker,
            media_kind=media_kind,
            filename=filename,
            frame_label=frame_label,
        )

        raw = vision_chat(
            prompt=prompt,
            image_path=image_path,
            json_mode=True,
            temperature=0,
            timeout=300,
            model_env="VISION_MODEL",
        )

        parsed = self._safe_json_load(raw)

        if not isinstance(parsed, dict):
            return {
                "media_content": raw.strip()
                if raw
                else "Could not analyze the visual attachment.",
                "extraction_result": self._empty_extraction_result(),
            }

        return parsed

    def _combine_video_frame_results(
        self,
        *,
        frame_results: List[Dict[str, Any]],
        caption: str,
        speaker: str,
        filename: str,
    ) -> Dict[str, Any]:
        prompt = f"""
You are an analyzer for sampled-frame videos

Important limitation:
Only {len(frame_results)} sampled frames were analyzed, not the full video.

Sender:
{speaker}

Filename:
{filename}

Caption written by sender:
{caption if caption.strip() else "No caption provided."}

Frame analyses:
{json.dumps(frame_results, ensure_ascii=False, indent=2)}

Return ONLY valid JSON with exactly these keys:
{{
  "media_content": "one concise factual video summary based only on the sampled frames. Mention that the video was analyzed using sampled frames.",
  "extraction_result": {{
    "is_URL": true or false,
    "URLs": "non" or ["..."],
    "is_brand": true or false,
    "brands": "non" or ["..."],
    "phone_numbers": "non" or ["..."],
    "emails": "non" or ["..."]
  }}
}}

Rules:
- If the frames show URLs, phone numbers, emails, QR/payment instructions, money amounts, app names, logos, brands, transaction IDs, or account details, include them in media_content.
- Extract only visible or strongly readable URLs, phone numbers, emails, and brands.
- If unclear, use "non".
""".strip()

        try:
            raw = llm_chat(
                [{"role": "user", "content": prompt}],
                json_mode=True,
                temperature=0,
                timeout=300,
                model_env="CONVERSATION_MODEL",
            )
            parsed = self._safe_json_load(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

        combined_content = " ".join(
            item.get("media_content", "")
            for item in frame_results
            if item.get("media_content")
        ).strip()

        combined_extraction = self._merge_extraction_results(
            [item.get("extraction_result", {}) for item in frame_results]
        )

        return {
            "media_content": (
                "This video was analyzed using sampled frames, not every frame. "
                + (combined_content or "No clear visual content could be identified.")
            ),
            "extraction_result": combined_extraction,
        }

    # ------------------------------------------------------------------
    # Prompts
    # ------------------------------------------------------------------

    def _build_vision_prompt(
        self,
        *,
        caption: str,
        speaker: str,
        media_kind: str,
        filename: str,
        frame_label: str,
    ) -> str:
        return f"""
You are a visual attachment analyzer.

Sender:
{speaker}

Media kind:
{media_kind}

Frame:
{frame_label}

Filename:
{filename}

Caption written by sender:
{caption if caption.strip() else "No caption provided."}

Task:
Describe the visual content and extract visible artifacts.

Return ONLY valid JSON with exactly these keys:
{{
  "media_content": "plain-language factual description of what the image/frame shows, including any visible text, logos, brands, URLs, phone numbers, emails, QR/payment instructions, money amounts, account balances, transaction details, or suspicious-looking claims",
  "extraction_result": {{
    "is_URL": true or false,
    "URLs": "non" or ["..."],
    "is_brand": true or false,
    "brands": "non" or ["..."],
    "phone_numbers": "non" or ["..."],
    "emails": "non" or ["..."]
  }}
}}

Rules:
- If text is visible, include the important visible text.
- Extract URLs, phone numbers, emails, and brands only if visible or strongly readable.
- A logo/app/company name may count as a brand.
- Do not extract social handles as phone numbers/emails.
- If there is no URL, phone, email, or brand, use "non" for that field.
""".strip()

    # ------------------------------------------------------------------
    # Turn text construction
    # ------------------------------------------------------------------

    def _build_turn_text(
        self,
        *,
        caption: str,
        media_content: str,
        media_kind: str,
        extraction_result: Dict[str, Any],
    ) -> str:
        caption = caption.strip() or "No caption provided."
        media_content = media_content.strip()

        if media_kind == "video":
            label = "Video content summary"
        else:
            label = "Image content summary"

        artifact_line = self._format_extracted_artifacts(extraction_result)

        parts = [
            f"Caption: {caption}",
            f"{label}: {media_content}",
        ]

        if artifact_line:
            parts.append(f"Extracted visual artifacts: {artifact_line}")

        return "\n\n".join(parts).strip()

    def _format_extracted_artifacts(self, extraction_result: Dict[str, Any]) -> str:
        pieces: List[str] = []

        urls = extraction_result.get("URLs", "non")
        brands = extraction_result.get("brands", "non")
        phones = extraction_result.get("phone_numbers", "non")
        emails = extraction_result.get("emails", "non")

        if isinstance(urls, list) and urls:
            pieces.append("URLs: " + ", ".join(urls))

        if isinstance(brands, list) and brands:
            pieces.append("Brands: " + ", ".join(brands))

        if isinstance(phones, list) and phones:
            pieces.append("Phone numbers: " + ", ".join(phones))

        if isinstance(emails, list) and emails:
            pieces.append("Emails: " + ", ".join(emails))

        return "; ".join(pieces)

    # ------------------------------------------------------------------
    # Normalization
    # ------------------------------------------------------------------

    def _normalize_media_content(self, value: Any) -> str:
        text = str(value or "").strip()
        if not text:
            return "No clear visual content could be identified."
        return text

    def _empty_extraction_result(self) -> Dict[str, Any]:
        return {
            "is_URL": False,
            "URLs": "non",
            "is_brand": False,
            "brands": "non",
            "phone_numbers": "non",
            "emails": "non",
        }

    def _normalize_extraction_result(self, parsed: Any) -> Dict[str, Any]:
        if not isinstance(parsed, dict):
            return self._empty_extraction_result()

        urls = self._normalize_list_or_non(parsed.get("URLs", "non"))
        brands = self._normalize_list_or_non(parsed.get("brands", "non"))
        phones = self._normalize_list_or_non(parsed.get("phone_numbers", "non"))
        emails = self._normalize_list_or_non(parsed.get("emails", "non"))

        return {
            "is_URL": urls != "non",
            "URLs": urls,
            "is_brand": brands != "non",
            "brands": brands,
            "phone_numbers": phones,
            "emails": emails,
        }

    def _normalize_list_or_non(self, value: Any) -> Any:
        if value in [None, "", "non", "none", "null"]:
            return "non"

        if isinstance(value, list):
            cleaned = [str(x).strip() for x in value if str(x).strip()]
            return cleaned if cleaned else "non"

        text = str(value).strip()
        if not text or text.lower() in {"non", "none", "null"}:
            return "non"

        return [text]

    def _merge_extraction_results(
        self, extraction_results: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        urls: List[str] = []
        brands: List[str] = []
        phones: List[str] = []
        emails: List[str] = []

        for result in extraction_results:
            normalized = self._normalize_extraction_result(result)

            self._extend_artifact_list(urls, normalized.get("URLs"))
            self._extend_artifact_list(brands, normalized.get("brands"))
            self._extend_artifact_list(phones, normalized.get("phone_numbers"))
            self._extend_artifact_list(emails, normalized.get("emails"))

        urls = self._dedupe_preserve_order(urls)
        brands = self._dedupe_preserve_order(brands)
        phones = self._dedupe_preserve_order(phones)
        emails = self._dedupe_preserve_order(emails)

        return {
            "is_URL": bool(urls),
            "URLs": urls if urls else "non",
            "is_brand": bool(brands),
            "brands": brands if brands else "non",
            "phone_numbers": phones if phones else "non",
            "emails": emails if emails else "non",
        }

    def _extend_artifact_list(self, target: List[str], value: Any) -> None:
        if value in [None, "non", "none", "null", ""]:
            return

        if isinstance(value, list):
            for item in value:
                cleaned = str(item).strip()
                if cleaned:
                    target.append(cleaned)
            return

        cleaned = str(value).strip()
        if cleaned:
            target.append(cleaned)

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
    # File helpers
    # ------------------------------------------------------------------

    def _decode_base64_image(self, image_base64: str) -> bytes:
        raw = image_base64.strip()

        if "," in raw and raw.lower().startswith("data:"):
            raw = raw.split(",", 1)[1]

        try:
            return base64.b64decode(raw, validate=True)
        except Exception as e:
            raise ValueError(f"Invalid base64 image/frame data: {e}")

    def _guess_suffix(self, filename: str) -> str:
        name = (filename or "").lower()

        if name.endswith(".jpg") or name.endswith(".jpeg"):
            return ".jpg"
        if name.endswith(".webp"):
            return ".webp"
        if name.endswith(".gif"):
            return ".gif"

        return ".png"

    def _safe_json_load(self, text: str) -> Optional[Dict[str, Any]]:
        try:
            return json.loads(text)
        except Exception:
            return None

    def _safe_remove(self, path: str) -> None:
        try:
            os.remove(path)
        except OSError:
            pass