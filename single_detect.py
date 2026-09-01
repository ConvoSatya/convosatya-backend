import json
from datetime import datetime
from typing import Any, Dict

from requests.structures import CaseInsensitiveDict

from config import serper_cloud_API_key
from extractor import Extractor
from verifier import Verifier
from final_detector import FinalDetector
from advice_generator import AdviceGenerator


class SMSPhishingDetector:
    def __init__(self, serper_cloud_API_key: str):
        self.serper_cloud_API_key = serper_cloud_API_key

        self.extractor = Extractor()
        self.verifier = Verifier()
        self.final_detector = FinalDetector()
        self.advice_generator = AdviceGenerator()

    def detect_sms_phishing(
        self,
        sms_message: str,
        output_dir: str = "output",
        reset_output_dir: bool = True,
        enable_redirect_chain: bool = True,
        enable_brand_search: bool = True,
        enable_screenshot: bool = True,
        enable_html_content: bool = True,
        enable_domain_info: bool = True,
    ) -> bool:
        initial_analysis = self.extractor.extract(sms_message)

        verified_analysis = self.verifier.verify(
            sms_message=sms_message,
            extraction_result=initial_analysis,
            output_dir=output_dir,
            reset_output_dir=reset_output_dir,
            enable_redirect_chain=enable_redirect_chain,
            enable_brand_search=enable_brand_search,
            enable_screenshot=enable_screenshot,
            enable_html_content=enable_html_content,
            enable_domain_info=enable_domain_info,
        )

        detection_result = self.final_detector.detect(sms_message, verified_analysis)
        detection_prompt = detection_result.pop("detection_prompt", "")

        user_friendly_output = self.advice_generator.generate(
            sms_message, detection_result
        )

        complete_analysis = {
            **verified_analysis,
            "SMS": sms_message,
            "detect_result": detection_result,
            "user_friendly_output": user_friendly_output,
            "detection_prompt": detection_prompt,
        }

        self._save_analysis_results(complete_analysis, output_dir)

        return detection_result.get("category", True)

    def _save_analysis_results(self, analysis: Dict, output_dir: str):
        cleaned_analysis = self._prepare_for_json_serialization(analysis)

        import os

        os.makedirs(output_dir, exist_ok=True)

        output_file = os.path.join(output_dir, "analysis_output.json")
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(cleaned_analysis, f, indent=2, ensure_ascii=False)

    def _prepare_for_json_serialization(self, data: Any):
        if isinstance(data, CaseInsensitiveDict):
            return dict(data)
        elif isinstance(data, datetime):
            return data.isoformat()
        elif isinstance(data, set):
            return list(data)
        elif isinstance(data, dict):
            return {k: self._prepare_for_json_serialization(v) for k, v in data.items()}
        elif isinstance(data, list):
            return [self._prepare_for_json_serialization(item) for item in data]
        else:
            return data


def detect_sms_phishing(
    sms_message: str,
    serper_cloud_API_key: str,
    output_dir: str = "output",
) -> bool:
    detector = SMSPhishingDetector(serper_cloud_API_key)
    return detector.detect_sms_phishing(sms_message, output_dir)


if __name__ == "__main__":
    test_sms = "T-Mobile: Your temporary PIN for the number 2032230745 is 346758. Provide this verification code to the T-Mobile representative currently assisting you. For your security NEVER share your verification code with anyone else. T-Mobile will NEVER proactively contact you to ask for your code. If you did not request this PIN please call 8009379337 or 611 from your T-Mobile phone. Please visit https://www.t-mobile.com/ if you have further queries."

    detector = SMSPhishingDetector(serper_cloud_API_key)
    result = detector.detect_sms_phishing(test_sms, "analysis_output")
    print(f"Phishing detected: {result}")
