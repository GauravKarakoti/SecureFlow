# Negative fixture: environment variable lookups and placeholders only (#2993)
import os

HUGGINGFACEHUB_API_TOKEN = os.environ["HUGGINGFACEHUB_API_TOKEN"]
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
REPLICATE_API_TOKEN = os.environ.get("REPLICATE_API_TOKEN", "")
MISTRAL_API_KEY = "YOUR_MISTRAL_API_KEY"
PERPLEXITY_API_KEY = "${PERPLEXITY_API_KEY}"
ELEVENLABS_API_KEY = "placeholder_elevenlabs_key"

# Env var names documented without literal values:
SUPPORTED_ENV_VARS = [
    "HF_TOKEN",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "ELEVENLABS_API_KEY",
]
