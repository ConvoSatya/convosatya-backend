import os
from dotenv import load_dotenv

load_dotenv()

# Provider selection
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "ollama").strip().lower()

# Ollama fallback/local settings
ollama_base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
ollama_model = os.getenv("OLLAMA_MODEL", "deepseek-v3.1:671b-cloud")
vision_model = os.getenv("VISION_MODEL", "qwen3-vl:30b")

# OpenAI cloud settings
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")

# State encryption
FAUST_STATE_ENCRYPTION_KEY = os.getenv("FAUST_STATE_ENCRYPTION_KEY", "")

# Search / verification API
serper_cloud_API_key = os.getenv("SERPER_CLOUD_API_KEY", "")

# Demo quota file
FAUST_DEMO_QUOTA_FILE = os.getenv("FAUST_DEMO_QUOTA_FILE", "demo_quotas.json")

# HTTP User-Agent header
http_request_header = {
    "User-Agent": os.getenv(
        "HTTP_USER_AGENT",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36",
    )
}