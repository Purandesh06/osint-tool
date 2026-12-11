"""Central configuration. Secrets are read from environment variables / .env."""
import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # python-dotenv is optional
    pass

# --- Networking -------------------------------------------------------------
HTTP_TIMEOUT = int(os.getenv("HTTP_TIMEOUT", "15"))   # seconds per request
MAX_WORKERS = int(os.getenv("MAX_WORKERS", "8"))      # parallel threads
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36 OSINT-Tool/1.0"
)

# --- Optional API keys ------------------------------------------------------
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
HUNTER_API_KEY = os.getenv("HUNTER_API_KEY", "")

# --- Output -----------------------------------------------------------------
DEFAULT_OUTPUT_DIR = "reports"
