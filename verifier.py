import json
import os
import shutil
import subprocess
import base64
from urllib.parse import urlparse
from typing import Dict, List, Optional, Tuple, Any
import hashlib

import requests
import whois

try:
    from docling.document_converter import DocumentConverter
except Exception:
    DocumentConverter = None
from llm_client import llm_chat

from config import (
    serper_cloud_API_key,
    http_request_header,
    ollama_base_url,
    ollama_model,
    vision_model,
)


class Verifier:
    def __init__(self):
        self.serper_cloud_API_key = serper_cloud_API_key
        self.ollama_base_url = ollama_base_url
        self.ollama_model = ollama_model
        self.vision_model = vision_model

    def _llm_chat(self, messages: List[Dict], *, json_mode: bool) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="VERIFIER_MODEL",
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

    def _reset_output_dir(self, output_dir: str) -> None:
        if os.path.exists(output_dir):
            shutil.rmtree(output_dir, ignore_errors=True)
        os.makedirs(output_dir, exist_ok=True)

    def _normalize_url(self, url: str) -> str:
        if not (url.startswith("http://") or url.startswith("https://")):
            return "http://" + url
        return url

    def _url_artifact_stem(self, idx: int, url: str) -> str:
        """
        Create a stable per-URL artifact name so old screenshot/page files
        from another URL are never reused accidentally.
        """
        normalized = str(url or "").strip().lower()
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
        return f"screenshot_{idx}_{digest}"

    def _validate_url(self, url: str) -> Tuple[bool, str]:
        try:
            parsed = urlparse(url)
            host = parsed.hostname or ""
            if not host:
                return False, "missing_hostname"
            if " " in host or "%20" in host:
                return False, "hostname_contains_space"
            if len(host) > 253:
                return False, "hostname_too_long"
            if "." not in host:
                return False, "hostname_missing_dot"
            return True, "ok"
        except Exception as e:
            return False, f"parse_error:{type(e).__name__}"

    def _expand_url(self, url: str) -> Optional[str]:
        try:
            response = requests.head(
                url, allow_redirects=True, headers=http_request_header, timeout=10
            )
            return response.url
        except Exception:
            return None

    def _get_redirect_chain(self, url: str):
        try:
            response = requests.head(
                url, allow_redirects=True, headers=http_request_header
            )

            response_chain = []
            response_status = []

            if response.history:
                for resp in response.history:
                    response_chain.append(resp.url)
                    response_status.append(resp.status_code)

            response_chain.append(response.url)
            response_status.append(response.status_code)

            return list(zip(response_chain, response_status))
        except requests.RequestException:
            return "non"

    def _get_domain_info(self, url: str) -> str:
        try:
            domain = url.split("//")[-1].split("/")[0]
            domain_info = whois.whois(domain)
            return str(domain_info)
        except Exception:
            return "non"

    def _is_pdf(self, url: str) -> bool:
        try:
            if url.lower().split("?")[0].endswith(".pdf"):
                return True

            response = requests.head(
                url, allow_redirects=True, headers=http_request_header, timeout=10
            )
            content_type = (response.headers.get("Content-Type") or "").lower()
            return "application/pdf" in content_type
        except Exception:
            return False

    def _extract_with_docling(self, source: str, output_dir: str, idx: int) -> str:

        if DocumentConverter is None:
            return "Docling is not available in this deployment; PDF extraction is disabled."

        try:
            if not hasattr(self, "_docling_converter"):
                self._docling_converter = DocumentConverter()

            result = self._docling_converter.convert(source)
            markdown = result.document.export_to_markdown()

            md_path = os.path.join(output_dir, f"docling_{idx}.md")
            with open(md_path, "w", encoding="utf-8") as f:
                f.write(markdown)

            return markdown[:10000] if len(markdown) > 10000 else markdown
        except Exception as e:
            return f"Docling extraction failed: {e}"

    def _take_screenshot(self, url: str, screenshot_path: str):
        try:
            subprocess.run(
                ["node", "crawler_proj/crawler.js", url, screenshot_path],
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.SubprocessError as e:
            print(f"Screenshot capture failed: {e}")
            raise

    def _analyze_screenshot_with_vision_model(self, image_path: str) -> str:
        try:
            from llm_client import vision_chat

            prompt = """You are a website screenshot analysis assistant. Your primary function is to analyze website screenshots, provide a detailed description of the content, and determine the purpose of the page. For instance:
            If the screenshot shows a news site, summarize the main news topics or articles.
            Identify any logos, brands, or key visual elements.
            The URL might be redirected to a robot-human verification page. If the screenshot is a blank page, mention that the content might be hidden behind a verification wall.
            Your response should be in English and plain text, without any markdown or HTML formatting. Your response should be in 15 sentences or less."""

            return vision_chat(
                prompt,
                image_path,
                json_mode=False,
                temperature=0,
                timeout=300,
                model_env="VISION_MODEL",
            )

        except Exception as e:
            print(f"Screenshot analysis failed: {e}")
            return "non"

    def _analyze_html_content(
        self,
        output_dir: str,
        artifact_stem: str,
        expected_url: str = "",
    ) -> Tuple[str, str]:
        try:
            artifact_path = os.path.join(output_dir, f"{artifact_stem}_page.json")

            if not os.path.exists(artifact_path):
                content = "No local page-text artifact found. The page may not have been rendered yet."
                return content, content

            with open(artifact_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            source_url = str(data.get("source_url", "") or "").strip()
            final_url_from_artifact = str(data.get("final_url", "") or "").strip()

            if expected_url:
                expected_host = (urlparse(expected_url).hostname or "").lower().replace("www.", "")
                source_host = (urlparse(source_url).hostname or "").lower().replace("www.", "")
                final_host = (
                    (urlparse(final_url_from_artifact).hostname or "")
                    .lower()
                    .replace("www.", "")
                )

                if expected_host and expected_host not in {source_host, final_host}:
                    content = (
                        "Local page-text artifact was skipped because it belongs to a different URL. "
                        f"Expected host: {expected_host}. "
                        f"Artifact source host: {source_host or 'unknown'}. "
                        f"Artifact final host: {final_host or 'unknown'}."
                    )
                    return content, content

            title = data.get("title", "") or ""
            final_url = data.get("final_url", "") or ""
            focused = data.get("focused_text", "") or ""
            visible = data.get("visible_text", "") or ""

            chosen = focused if len(focused.strip()) >= 120 else visible

            combined = f"Title: {title}\nFinal URL: {final_url}\n\n{chosen}".strip()
            content = combined[:10000] if len(combined) > 10000 else combined

            summary = self._summarize_html_content(content)
            return content, summary

        except Exception as e:
            content = f"Could not extract local page text: {e}"
            return content, content

    def _summarize_html_content(self, content: str) -> str:
        prompt = (
            """Please summarize the content in English and determine whether the website has a block wall or not.
Your output should be in json format and should not have any other output:
- summary: the summary of the content in English. Within 500 words. Some website might have a robot-human verification page. If the website has no information available, mention that the content might be hidden behind a verification wall. Both phishing and legitimate websites can have a robot-human verification page. It doesn't necessarily indicate malicious intent."""
            + f"\n\nThe website content: {content}"
        )

        messages = [
            {
                "role": "system",
                "content": "Return ONLY valid JSON. No markdown, no extra text.",
            },
            {"role": "user", "content": prompt},
        ]

        try:
            content_summary = self._llm_chat(messages, json_mode=True)
            content_summary = self._clean_json_response(content_summary)
            return json.loads(content_summary)["summary"]
        except Exception:
            return "Could not analyze content"

    def analyze_urls(
        self,
        urls: List[str],
        output_dir: str,
        reset_output_dir: bool = False,
        enable_redirect_chain: bool = True,
        enable_brand_search: bool = True,
        enable_screenshot: bool = True,
        enable_html_content: bool = True,
        enable_domain_info: bool = True,
    ) -> Dict:
        if reset_output_dir:
            self._reset_output_dir(output_dir)
        else:
            os.makedirs(output_dir, exist_ok=True)

        url_analysis: Dict = {}

        for idx, url in enumerate(urls):
            url_analysis[idx] = {"URL": url}

            normalized_url = self._normalize_url(url)

            is_valid, reason = self._validate_url(normalized_url)
            url_analysis[idx]["url_valid"] = is_valid
            url_analysis[idx]["url_validity_reason"] = reason

            if not is_valid:
                url_analysis[idx]["final_URL"] = "non"
                url_analysis[idx]["redirect_chain"] = "non"
                url_analysis[idx]["domain_info"] = "non"
                url_analysis[idx]["screenshot_path"] = "non"
                url_analysis[idx]["Image_content"] = "non"
                url_analysis[idx]["is_pdf"] = False
                url_analysis[idx][
                    "URL_content"
                ] = f"Invalid URL format detected in SMS: {url}"
                url_analysis[idx]["html_summary"] = "URL is invalid; skipped visiting."
                continue

            final_url = self._expand_url(normalized_url)
            target_url = final_url or normalized_url
            url_analysis[idx]["final_URL"] = target_url

            if enable_redirect_chain:
                url_analysis[idx]["redirect_chain"] = self._get_redirect_chain(
                    normalized_url
                )
            else:
                url_analysis[idx]["redirect_chain"] = "non"

            if enable_domain_info:
                url_analysis[idx]["domain_info"] = self._get_domain_info(normalized_url)
            else:
                url_analysis[idx]["domain_info"] = "non"

            is_pdf = False
            if enable_html_content:
                try:
                    is_pdf = self._is_pdf(target_url)
                except Exception:
                    is_pdf = False
            url_analysis[idx]["is_pdf"] = is_pdf

            if enable_html_content and is_pdf:
                try:
                    doc_text = self._extract_with_docling(target_url, output_dir, idx)
                    url_analysis[idx][
                        "URL_content"
                    ] = f"[Docling PDF Extract]\n{doc_text}"
                    url_analysis[idx]["html_summary"] = self._summarize_html_content(
                        url_analysis[idx]["URL_content"]
                    )
                except Exception as e:
                    print(f"Docling extraction failed (idx={idx}): {e}")
                    url_analysis[idx]["URL_content"] = "non"
                    url_analysis[idx]["html_summary"] = "non"

                url_analysis[idx]["screenshot_path"] = "non"
                url_analysis[idx]["Image_content"] = "non"
                continue

            artifact_stem = self._url_artifact_stem(idx, target_url)
            screenshot_path = os.path.join(output_dir, f"{artifact_stem}.png")

            if enable_screenshot or enable_html_content:
                try:
                    if not os.path.exists(screenshot_path):
                        self._take_screenshot(target_url, screenshot_path)
                    url_analysis[idx]["screenshot_path"] = screenshot_path
                except Exception as e:
                    print(f"Screenshot capture failed (idx={idx}): {e}")
                    url_analysis[idx]["screenshot_path"] = "non"
                    url_analysis[idx]["Image_content"] = "non"
                    url_analysis[idx]["URL_content"] = "non"
                    url_analysis[idx]["html_summary"] = "non"
                    continue
            else:
                url_analysis[idx]["screenshot_path"] = "non"

            if enable_screenshot:
                try:
                    url_analysis[idx]["Image_content"] = (
                        self._analyze_screenshot_with_vision_model(screenshot_path)
                    )
                except Exception as e:
                    print(f"Vision analysis failed (idx={idx}): {e}")
                    url_analysis[idx]["Image_content"] = "non"
            else:
                url_analysis[idx]["Image_content"] = "non"

            if enable_html_content:
                try:
                    html_content, html_summary = self._analyze_html_content(
                        output_dir=output_dir,
                        artifact_stem=artifact_stem,
                        expected_url=target_url,
                    )
                    url_analysis[idx]["URL_content"] = html_content
                    url_analysis[idx]["html_summary"] = html_summary
                except Exception as e:
                    print(f"Local text analysis failed (idx={idx}): {e}")
                    url_analysis[idx]["URL_content"] = "non"
                    url_analysis[idx]["html_summary"] = "non"
            else:
                url_analysis[idx]["URL_content"] = "non"
                url_analysis[idx]["html_summary"] = "non"

        return url_analysis

    def _google_search_brand(self, brand_name: str) -> List[str]:
        try:
            endpoint = "https://google.serper.dev/search"
            headers = {
                "X-API-KEY": self.serper_cloud_API_key,
                "Content-Type": "application/json",
            }
            payload = {
                "q": f"{brand_name} official site",
                "num": 5,
                "gl": "us",
                "hl": "en",
            }

            response = requests.post(
                endpoint, headers=headers, json=payload, timeout=20
            )
            response.raise_for_status()
            data = response.json()

            links: List[str] = []

            kg_site = (data.get("knowledgeGraph") or {}).get("website")
            if kg_site:
                links.append(kg_site)

            for item in data.get("organic") or []:
                link = item.get("link")
                if link and link not in links:
                    links.append(link)
                if len(links) >= 5:
                    break

            domains: List[str] = []
            for url in links:
                host = urlparse(url).hostname or ""
                host = host.lower()
                if host.startswith("www."):
                    host = host[4:]
                if host and host not in domains:
                    domains.append(host)

            domain_line = "DOMAINS: " + (", ".join(domains) if domains else "non")
            return [domain_line] + links[:4]

        except Exception as e:
            print(f"Brand search failed (Serper): {e}")
            return []

    def search_brand_domains(self, brands: List[str]) -> Dict:
        brand_search = {}

        for idx, brand in enumerate(brands):
            brand_search[idx] = {
                "brand_name": brand,
                "brand_domain": self._google_search_brand(brand),
            }

        return brand_search

    def _google_search_contact(self, query: str) -> List[Dict]:
        try:
            endpoint = "https://google.serper.dev/search"
            headers = {
                "X-API-KEY": self.serper_cloud_API_key,
                "Content-Type": "application/json",
            }
            payload = {"q": query, "num": 5, "gl": "us", "hl": "en"}

            response = requests.post(
                endpoint, headers=headers, json=payload, timeout=20
            )
            response.raise_for_status()
            data = response.json()

            results: List[Dict] = []

            kg = data.get("knowledgeGraph") or {}
            if kg:
                website = kg.get("website") or ""
                title = kg.get("title") or ""
                description = kg.get("description") or ""
                if website or title or description:
                    results.append(
                        {
                            "source": "knowledgeGraph",
                            "title": title,
                            "link": website,
                            "snippet": description,
                            "domain": (urlparse(website).hostname or "")
                            .lower()
                            .replace("www.", ""),
                        }
                    )

            for item in (data.get("organic") or [])[:5]:
                link = item.get("link") or ""
                results.append(
                    {
                        "source": "organic",
                        "title": item.get("title") or "",
                        "link": link,
                        "snippet": item.get("snippet") or "",
                        "domain": (urlparse(link).hostname or "")
                        .lower()
                        .replace("www.", ""),
                    }
                )

            return results

        except Exception as e:
            print(f"Contact search failed (Serper) for query={query}: {e}")
            return []

    def search_contacts(
        self,
        phone_numbers,
        emails,
        claimed_brands: List[str],
    ) -> Dict:
        output = {"phones": {}, "emails": {}}

        phones = [] if phone_numbers in [None, "non"] else list(phone_numbers)
        ems = [] if emails in [None, "non"] else list(emails)

        brand_prefix = " ".join(
            [b for b in claimed_brands if isinstance(b, str) and b.strip()]
        ).strip()

        for phone in phones:
            phone_str = str(phone).strip()
            is_short_code = phone_str.isdigit() and len(phone_str) <= 4

            if is_short_code and brand_prefix:
                query = f"{brand_prefix} {phone_str}"
            else:
                query = f'"{phone_str}"'

            output["phones"][phone_str] = self._google_search_contact(query)

        for email in ems:
            email_str = str(email).strip()
            output["emails"][email_str] = self._google_search_contact(f'"{email_str}"')

        return output

    def verify_brand_and_contacts(
        self,
        claimed_brands: List[str],
        contact_search: Dict,
        brand_search: Dict,
        sms_url_hosts: List[str],
    ) -> Dict:
        payload = {
            "claimed_brands": claimed_brands,
            "sms_url_hosts": sms_url_hosts,
            "brand_search": brand_search,
            "contact_search": contact_search,
        }

        schema_template = """{
        "brand_verification": {
            "claimed_brand": "single claimed brand if available, else concatenate multiple brands into one string, else non",
            "match": true|false,
            "reasoning": "..."
        },
        "contact_verification": {
            "phones": {
            "<phone>": {
                "match": true|false,
                "reasoning": "..."
            }
            },
            "emails": {
            "<email>": {
                "match": true|false,
                "reasoning": "..."
            }
            }
        }
        }"""

        prompt = f"""
        I want you to act as an information verifier, and therefore, you will be provided with supporting information from a SMS that you have to verify and sufficient evidences to help you verify. For this, you will be performing TWO tasks:
        1) Brand Verification: For this task you are provided with claimed_brands (what brand the SMS is claiming to be from.), sms_url_hosts (to check whether the link host aligns with the claimed brand), brand_search (this contains the search-derived evidence about official domains for the claimed brand). Using these information, determine whether the claimed brand(s) are supported by their specific brand_search results and SMS URL hosts.
        2) Contact verification: For each phone number and email, determine whether it belongs to the claimed brand(s). For EACH phone number and email, use ONLY that contact's own search results. Keep note that brand verification might be positive, but contact verification can still be negative.

        Reasoning rules:
        1. Keep reasoning concise: 1 to 3 sentences.
        2. For each phone/email reasoning, refer only to that contact's own search results.

        Return JSON with exactly this schema:
        {schema_template}

        Input JSON:
        {json.dumps(payload, ensure_ascii=False)}
        """.strip()

        messages = [
            {
                "role": "system",
                "content": "Return ONLY valid JSON. No markdown, no extra text.",
            },
            {"role": "user", "content": prompt},
        ]

        try:
            content = self._llm_chat(messages, json_mode=True)
            content = self._clean_json_response(content)
            parsed = self._safe_json_load(content)
            return (
                parsed
                if isinstance(parsed, dict)
                else {"error": "LLM returned non-JSON object", "raw": content}
            )
        except Exception as e:
            return {
                "error": f"verify_brand_and_contacts_failed:{type(e).__name__}",
                "detail": str(e),
            }

    def verify(
        self,
        sms_message: str,
        extraction_result: Dict,
        output_dir: str = "output",
        reset_output_dir: bool = True,
        enable_redirect_chain: bool = True,
        enable_brand_search: bool = True,
        enable_screenshot: bool = True,
        enable_html_content: bool = True,
        enable_domain_info: bool = True,
    ) -> Dict:
        analysis = dict(extraction_result)

        if reset_output_dir:
            self._reset_output_dir(output_dir)
        else:
            os.makedirs(output_dir, exist_ok=True)

        if analysis.get("is_URL") and analysis.get("URLs") != "non":
            url_analysis = self.analyze_urls(
                analysis["URLs"],
                output_dir=output_dir,
                reset_output_dir=False,
                enable_redirect_chain=enable_redirect_chain,
                enable_brand_search=enable_brand_search,
                enable_screenshot=enable_screenshot,
                enable_html_content=enable_html_content,
                enable_domain_info=enable_domain_info,
            )
            analysis["URLs"] = url_analysis

            if enable_brand_search and analysis.get("is_brand"):
                brand_analysis = self.search_brand_domains(analysis["brands"])
                for url_idx in url_analysis:
                    analysis["URLs"][url_idx]["brand_search"] = brand_analysis

        try:
            phones = analysis.get("phone_numbers", "non")
            emails = analysis.get("emails", "non")

            has_phones = (
                phones not in [None, "non"]
                and isinstance(phones, list)
                and len(phones) > 0
            )
            has_emails = (
                emails not in [None, "non"]
                and isinstance(emails, list)
                and len(emails) > 0
            )

            claimed_brands = analysis.get("brands", [])
            if claimed_brands in [None, "non"]:
                claimed_brands = []

            sms_url_hosts = []
            if analysis.get("is_URL") and analysis.get("URLs") != "non":
                for _, url_data in (analysis.get("URLs") or {}).items():
                    final_or_raw_url = (
                        url_data.get("final_URL") or url_data.get("URL") or ""
                    )
                    host = (urlparse(final_or_raw_url).hostname or "").lower()
                    if host.startswith("www."):
                        host = host[4:]
                    if host:
                        sms_url_hosts.append(host)

            brand_search = "non"
            if analysis.get("is_brand") and claimed_brands:
                brand_search = self.search_brand_domains(claimed_brands)

            if analysis.get("is_brand") and (
                has_phones or has_emails or (analysis.get("is_URL") and sms_url_hosts)
            ):
                contact_search = self.search_contacts(phones, emails, claimed_brands)
                analysis["contact_search"] = contact_search

                analysis["brand_contact_verification"] = self.verify_brand_and_contacts(
                    claimed_brands=claimed_brands,
                    contact_search=contact_search,
                    brand_search=brand_search if brand_search != "non" else {},
                    sms_url_hosts=sms_url_hosts,
                )
            else:
                analysis["contact_search"] = "non"
                analysis["brand_contact_verification"] = "non"

        except Exception as e:
            analysis["contact_search"] = {
                "error": f"{type(e).__name__}",
                "detail": str(e),
            }
            analysis["brand_contact_verification"] = {
                "error": f"{type(e).__name__}",
                "detail": str(e),
            }

        return analysis
