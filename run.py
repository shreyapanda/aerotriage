"""Start the AeroTriage web app on http://127.0.0.1:8000 (localhost only)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

import uvicorn  # noqa: E402

from aerotriage.api import create_app  # noqa: E402
from aerotriage.config import load_settings  # noqa: E402

if __name__ == "__main__":
    settings = load_settings()
    print("AeroTriage take-home - fictional data only.")
    print("Open http://127.0.0.1:8000")
    if settings.auth_enabled:
        print(f"Sign in as '{settings.owner_user}' (owner) or '{settings.guest_user}' (guest).")
        print("The passwords are in the .env file next to this script.")
    else:
        print("Login is switched off (AUTH_ENABLED=false). Use this only on your own machine.")
    uvicorn.run(create_app(settings), host="127.0.0.1", port=8000, log_level="warning")
