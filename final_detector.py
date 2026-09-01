import json
import time
import requests
from typing import Dict, List

from config import ollama_base_url, ollama_model
from llm_client import llm_chat

class FinalDetector:
    def __init__(self):
        self.ollama_base_url = ollama_base_url
        self.ollama_model = ollama_model

    def _llm_chat(self, messages: List[Dict], *, json_mode: bool) -> str:
        return llm_chat(
            messages,
            json_mode=json_mode,
            temperature=0,
            timeout=300,
            model_env="FINAL_DETECTOR_MODEL",
        )

    def _clean_json_response(self, content: str) -> str:
        content = content.replace("\n", "")
        content = content.replace("```json", "")
        content = content.replace("```", "")
        return content.strip()

    def _get_detection_prompt_template(self) -> str:
        return """I want you to act as a spam detector to determine whether a given message is phishing, spam, or legitimate. Your analysis should be thorough and evidence-based. 
    
        Message format note:
        The input may be a normal text message, or it may represent a photo/image message.
        If the message contains labels such as "Caption:" and "Image content summary:", treat them as one communication turn.
        - "Caption:" is the text written by the sender with the image.
        - "Image content summary:" is a system-generated description of the attached image.
        
        Analyze the message by following these steps:
        1. If the message contains ANY phone number or email that is not supported its search results, flag it as phishing. Matching of some contacts is not sufficient, if ANY of the contacts do not match, you do not have to analyze the message anymore and flag it as phishing.
        2. If the message is promoting any of the following categories: Online gambling, bets, spins, digital currency, lottery, it is either spam or phishing.
        Adult content exception: Adult/sexual language is NOT automatically spam/phishing.
        - If it looks like a personal/consensual conversation (e.g., casual tone, inside-joke vibe, no link, no money request, no “subscribe/join/click,” no brand/service being sold), treat it like a normal personal message and do NOT flag it just for being explicit.
        - If it looks like promotion/solicitation (porn site/app promotion, escort/meetup solicitation, “click/join/subscribe,” shortened links, payment request, monetization, or mass-marketing tone), then it is spam/phishing.
        3. The message is legitimate if it is from known organizations, such as appointment reminders,  OTP (One-Time Password) verification, delivery notifications, account updates, tracking information, or other expected messages.
        4. The message is considered legitimate if it involves a conversation between friends, family members, or colleagues.
        5. Promotions and advertisements are considered spam. The message is spam if it is promotion from legitimate companies and is not impersonating any brand, but it is advertisements, app download promotions, sales promotions, donation requests, event promotions, online loan services, or other irrelevant information.
        6. The message is phishing if it is fraudulent and attempts to deceive recipients into providing sensitive information or clicking malicious links. Phishing message may exhibit the following characteristics:
        Promotions or Rewards: Some phishing message offer fake prizes, rewards, or other incentives to lure recipients into clicking links or providing personal information.
        Urgent or Alarming Language: Phishing messages often create a sense of urgency or fear, such as threats of account suspension, missed payments, or urgent security alerts.
        Suspicious Links: Phishing messages may contain links to fake websites designed to steal personal information.
        Requests for Personal Information: Phishing message may ask for sensitive information like passwords, credit card numbers, social security numbers, or other personal details.
        Grammatical and Spelling Errors: Many phishing messages contain grammatical mistakes or unusual wording, which can be a red flag for recipients.
        Expired Domain: Phishing websites often use domains that expire quickly or are already listed for sale.
        Inconsistency: The URL may be irrelevant to the message content.
        7. Please be aware that: It is common to see shortened URLs in message. You can get the expanded URL from the provided redirection chain. Both phishing and legitimate URLs can be shortened. And both phishing and legitimate websites may use a robot-human verification page (CAPTCHA-like mechanism) before granting access the content.
        8. I will provide you with some external information if there is a URL in the message. The information includes:
        - Brand, phone and email verification summary: A summary of the verification results for the claimed brand(s) and any contact information (phone numbers, emails) found in the message. This includes whether the claimed brand is supported by search results and whether the contact information matches the claimed brand.
        - Redirect Chain: The URL may redirect through multiple intermediate links before reaching the final destination; if any of them is flagged as phishing, the original URL becomes suspicious.
        - Screenshot Description: A description of the website's screenshot, highlighting any notable visual elements.
        - HTML Content Summary: The title of HTML, and the summary of its content.
        - Domain Information: The domain registration details, including registrar, creation date, and DNS records, which are analyzed to verify the domain's legitimacy.
        9. Please give your rationales before making a decision. And your output should be in json format and should not have any other output:
        - brand_impersonated: brand name associated with the message, if applicable.
        - URL: any URL appears in message, if no URL, answer "non".
        - rationales: detailed rationales for the determination, up to 500 words. Directly give sentences, do not categorize the rationales. Only tell the reasons why the message is legitimate or not, do not include the reasons why the message is spam or phishing.
        - brief_reason: brief reason for the determination.
        - category: True or False. If the message is legitimate, output False. Else, output True.
        - advice: If the message is phishing, output potential risk and your advice for the recipients, such as ''Do not respond to this message or access the link.''

        Below is the information of the message:"""

    def build_detection_prompt(self, sms_message: str, analysis: Dict) -> str:
        prompt = self._get_detection_prompt_template()
        prompt += f"\n- Message to be analyzed: {sms_message}\n"

        brand_contact_verification = analysis.get("brand_contact_verification", "non")
        has_validation_summary = brand_contact_verification not in [
            None,
            "non",
        ] and isinstance(brand_contact_verification, dict)

        if has_validation_summary:
            brand_verification = brand_contact_verification.get(
                "brand_verification", {}
            )
            contact_verification = brand_contact_verification.get(
                "contact_verification", {}
            )

            if isinstance(brand_verification, dict) and brand_verification:
                prompt += (
                    f"- Brand Verification Summary: "
                    f"claimed_brand={brand_verification.get('claimed_brand', 'non')}, "
                    f"match={brand_verification.get('match', False)}, "
                    f"reasoning={brand_verification.get('reasoning', 'non')}\n"
                )

            phone_verification = (
                contact_verification.get("phones", {})
                if isinstance(contact_verification, dict)
                else {}
            )
            email_verification = (
                contact_verification.get("emails", {})
                if isinstance(contact_verification, dict)
                else {}
            )

            if isinstance(phone_verification, dict) and phone_verification:
                for phone, phone_data in phone_verification.items():
                    if not isinstance(phone_data, dict):
                        continue
                    prompt += (
                        f"- Phone Verification {phone}: "
                        f"match={phone_data.get('match', False)}, "
                        f"reasoning={phone_data.get('reasoning', 'non')}\n"
                    )

            if isinstance(email_verification, dict) and email_verification:
                for email, email_data in email_verification.items():
                    if not isinstance(email_data, dict):
                        continue
                    prompt += (
                        f"- Email Verification {email}: "
                        f"match={email_data.get('match', False)}, "
                        f"reasoning={email_data.get('reasoning', 'non')}\n"
                    )

        if analysis.get("is_URL") and analysis.get("URLs") != "non":
            urls = analysis.get("URLs", {})

            if isinstance(urls, dict) and len(urls) > 1:
                prompt += f"- There are {len(urls)} URLs in the SMS.\n"

            if isinstance(urls, dict):
                for url_idx, url_data in urls.items():
                    if not isinstance(url_data, dict):
                        continue

                    url = url_data.get("URL", "")
                    if len(urls) > 1:
                        prompt += f"- URL {url_idx}: {url}\n"
                    else:
                        prompt += f"- URL: {url}\n"

                    if url_data.get("redirect_chain") not in [None, "non"]:
                        prompt += (
                            f"- Redirect Chain of {url}: {url_data['redirect_chain']}\n"
                        )

                    if url_data.get("html_summary") not in [None, "non"]:
                        prompt += f"- Html Content Summary of {url}: {url_data['html_summary']}\n"

                    if url_data.get("domain_info") not in [None, "non"]:
                        prompt += f"- Domain Information of {url}: {url_data['domain_info']}\n"

                    if url_data.get("Image_content") not in [None, "non"]:
                        prompt += f"- Screenshot Description {url}: {url_data['Image_content']}\n"
        else:
            prompt += "- No URL in the SMS.\n"

        return prompt

    def perform_final_detection(self, prompt: str) -> Dict:
        messages = [
            {
                "role": "system",
                "content": "Return ONLY valid JSON. No markdown, no extra text.",
            },
            {"role": "user", "content": prompt},
        ]

        delays = [0.5, 1.0, 2.0]
        last_err = None

        for delay in [0.0] + delays:
            if delay > 0:
                time.sleep(delay)

            try:
                content = self._llm_chat(messages, json_mode=True)
                content = self._clean_json_response(content)

                if not content.strip():
                    raise ValueError("Empty JSON response from model")

                return json.loads(content)

            except Exception as e:
                last_err = e
                continue

        print(f"Detection analysis failed after retries: {last_err}")
        return {
            "category": True,
            "brief_reason": "Analysis failed",
            "advice": "Exercise caution",
        }

    def detect(self, sms_message: str, analysis: Dict) -> Dict:
        prompt = self.build_detection_prompt(sms_message, analysis)
        result = self.perform_final_detection(prompt)
        result["detection_prompt"] = prompt
        return result
