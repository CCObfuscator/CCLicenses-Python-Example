import threading

from cclicenses import LicenseError, UntrustedServerError


class LicenseGuard:
    """Signs in and keeps checking while the program runs, so a ban, a pause or the end of the
    license takes effect in about a minute and not at the next start."""

    ALLOWED_NETWORK_FAILURES = 5

    def __init__(self, client, key, hwid, version, program_hash, on_lost):
        self._client = client
        self._key = key
        self._hwid = hwid
        self._version = version
        self._program_hash = program_hash
        self._on_lost = on_lost
        self._stop = threading.Event()
        self.expires_at = 0

    def start(self, check_every):
        """Raises if the license is not valid or the server cannot be reached. Do not start without it."""
        self._sign_in()
        threading.Thread(target=self._watch, args=(check_every,), daemon=True).start()

    def stop(self):
        self._stop.set()

    def _sign_in(self):
        self._client.hello(self._version, self._program_hash)
        self._read_expiry(self._client.license(self._key, self._hwid))
        self._client.register_device()

    def _watch(self, check_every):
        failures = 0
        while not self._stop.wait(check_every):
            try:
                try:
                    self._read_expiry(self._client.check())
                except (LicenseError, ConnectionError):
                    # The session may just have ended. A new sign-in tells whether the license is still good.
                    self._sign_in()
                failures = 0
            except ConnectionError as error:
                failures += 1
                if failures >= self.ALLOWED_NETWORK_FAILURES:
                    return self._on_lost(str(error))
            except (LicenseError, UntrustedServerError, ValueError, KeyError) as error:
                return self._on_lost(str(error))

    def _read_expiry(self, data):
        self.expires_at = max(int(s["expiry"]) for s in data["info"]["subscriptions"])
