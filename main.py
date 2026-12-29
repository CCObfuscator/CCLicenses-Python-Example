"""python main.py --hash   prints the hash to approve in console > App settings > Program hash"""

import os
import sys
import time
from pathlib import Path

import config
from cclicenses import CCLicensesClient, LicenseError, UntrustedServerError
from guard import LicenseGuard
from hardware import hardware_id
from program_file import program_hash

KEY_FILE = Path("license.key")


def on_lost(reason):
    print(f"License stopped: {reason}", file=sys.stderr, flush=True)
    os._exit(1)  # in a real program: save the user's work first


def main():
    if "--hash" in sys.argv:
        print(program_hash())
        return 0

    key = KEY_FILE.read_text().strip() if KEY_FILE.exists() else input("License key: ").strip()
    client = CCLicensesClient(config.API_URL, config.APP_NAME, config.OWNER_ID, config.PUBLIC_KEY, config.TLS_PINS)
    guard = LicenseGuard(client, key, hardware_id(config.APP_NAME), config.VERSION, program_hash(), on_lost)
    try:
        guard.start(config.CHECK_EVERY)
    except LicenseError as error:
        print(f"Access denied: {error}", file=sys.stderr)
        return 1
    except UntrustedServerError as error:
        print(f"The license server cannot be trusted: {error}", file=sys.stderr)
        return 1
    except ConnectionError as error:
        print(f"Could not reach the license server: {error}", file=sys.stderr)
        return 1

    KEY_FILE.write_text(key)  # remember it only after it worked
    print("License active until", time.strftime("%Y-%m-%d %H:%M", time.localtime(guard.expires_at)))

    # ---- Your program starts here ----
    # Tip: keep something it needs on the server, such as a variable or a file, and ask for it now:
    #   settings = client.variable("settings")
    input("Running. Press Enter to exit.\n")

    guard.stop()
    client.logout()
    return 0


if __name__ == "__main__":
    sys.exit(main())
