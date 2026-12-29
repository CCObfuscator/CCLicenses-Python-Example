"""Values of YOUR application: console > Applications > Integration.

Keep them inside the program. In an editable file (json, ini, .env...) anyone could replace the
address and the public key, and point the program to a fake server.
None of them is secret. Never add your seller key here.
"""

API_URL = "https://YOUR-LICENSES-HOST/api/v1/"
APP_NAME = "YOUR_APP_NAME"
OWNER_ID = "YOUR_OWNER_ID"
PUBLIC_KEY = "YOUR_PUBLIC_KEY"  # 64 hex characters

# Sent when connecting. "Minimum client build" in App settings can reject old versions.
VERSION = "1.0.0"

# Optional TLS pins: base64 SHA-256 of a public key in the certificate chain. Leave it empty to use
# normal certificate checks. If you use it, always add a second backup pin (see README).
TLS_PINS: list[str] = []

# How often the license is checked again. Must stay below 120 seconds.
CHECK_EVERY = 60
