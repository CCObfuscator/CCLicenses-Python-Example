"""Client for the CCLicenses API v1.

Each session creates its own Ed25519 key pair and signs every request; every answer must be
signed with the key of your application.
"""

import base64
import hashlib
import http.client
import json
import ssl
import threading
import time
from urllib.parse import urlencode, urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class LicenseError(Exception):
    """The server answered, and the answer is no: wrong key, expired, banned, other computer..."""


class UntrustedServerError(Exception):
    """The answer cannot be trusted. Treat it as an attack, never as a network problem."""


class CCLicensesClient:
    def __init__(self, api_url, app_name, owner_id, public_key_hex, tls_pins=()):
        url = urlsplit(api_url)
        if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("The API address must use https.")
        if len(public_key_hex) != 64:
            raise ValueError("Set the 64-character public key of your application.")
        self._url = url
        self._app_name = app_name
        self._owner_id = owner_id
        self._server_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        self._pins = set(tls_pins)
        self._lock = threading.RLock()  # each request uses the nonce of the previous answer
        self._session_id = ""

    # ---- operations -------------------------------------------------------------------------

    def hello(self, version, program_hash=""):
        """Opens a session. It does not grant access by itself: sign in afterwards."""
        with self._lock:
            self._key = Ed25519PrivateKey.generate()
            self._public_key = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
            self._counter = 0
            self._session_id = self._post({"type": "hello", "cver": version, "chash": program_hash})["sid"]

    def license(self, key, hwid, code=""):
        """Signs in with a license key. The first time, the key is activated for this computer."""
        return self._call("license", key=key, hwid=hwid, code=code)

    def register(self, username, password, key, hwid):
        """Creates a user with a password, using a key nobody has used."""
        return self._call("register", username=username, **{"pass": password}, key=key, hwid=hwid)

    def login(self, username, password, hwid, code=""):
        return self._call("login", username=username, **{"pass": password}, hwid=hwid, code=code)

    def check(self):
        """Asks again if the license is still valid."""
        return self._call("check")

    def register_device(self):
        """Counts this computer against "Devices per user"."""
        return self._call("device")

    def variable(self, variable_id):
        """Reads a value you created in console > Variables."""
        return self._call("var", varid=variable_id)["message"]

    def file_url(self, file_id):
        """Link to a file you added in console > Files. It works once and lasts 60 seconds."""
        return self._call("file", fileid=file_id)["url"]

    def log(self, message):
        return self._call("log", message=message)

    def logout(self):
        return self._call("logout")

    # ---- protocol ---------------------------------------------------------------------------

    def _call(self, kind, **fields):
        with self._lock:
            if not self._session_id:
                raise RuntimeError("Call hello() first.")
            body = urlencode(fields)
            self._counter += 1
            # These six lines, in this order, are what the server verifies.
            digest = hashlib.sha256(body.encode()).hexdigest()
            message = "\n".join(["CCL1", kind, self._session_id, str(self._counter), self._nonce, digest])
            return self._post({
                "type": kind, "sid": self._session_id, "ctr": self._counter, "n": self._nonce,
                "sig": self._key.sign(message.encode()).hex(), "p": body,
            })

    def _post(self, form):
        form.update(app=self._app_name, ownerid=self._owner_id, cpub=self._public_key)
        status, headers, raw = self._send(urlencode(form))
        # An unsigned 5xx comes from a proxy or a server that is down: a connection problem, not an answer.
        if status >= 500 and "x-signature-ed25519" not in headers:
            raise ConnectionError(f"The license server is not available ({status}).")
        if raw == b"CC_INVALID_APP":
            raise LicenseError("Application not found. Check APP_NAME and OWNER_ID.")

        # Verify the exact bytes received, before reading anything from them.
        self._verify(headers.get("x-signature-timestamp", ""), headers.get("x-signature-ed25519", ""), raw)
        data = json.loads(raw)
        if data.get("ownerid") != self._owner_id:
            raise UntrustedServerError("The answer belongs to another application.")
        if data.get("n"):
            self._nonce = data["n"]
        if data.get("success") is not True:
            raise LicenseError(data.get("message", "Request rejected."))
        return data

    def _verify(self, timestamp, signature, body):
        if not timestamp.isdigit() or len(signature) != 128:
            raise UntrustedServerError("The answer is not signed.")
        # An old answer could have been recorded while the license was still valid.
        if abs(time.time() - int(timestamp)) > 60:
            raise UntrustedServerError("The answer is too old. Check the date and time of this computer.")
        try:
            self._server_key.verify(bytes.fromhex(signature), timestamp.encode() + body)
        except (InvalidSignature, ValueError):
            raise UntrustedServerError("The signature of the answer is not valid.") from None

    def _send(self, body):
        # http.client does not follow redirects, which is what we want here.
        if self._url.scheme == "https":
            connection = http.client.HTTPSConnection(self._url.netloc, timeout=15, context=ssl.create_default_context())
        else:
            connection = http.client.HTTPConnection(self._url.netloc, timeout=15)
        try:
            connection.connect()
            if self._pins:
                self._check_pins(connection.sock)
            connection.request("POST", self._url.path, body, {
                "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "CCLicenses-Python/1.0",
            })
            response = connection.getresponse()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        except (http.client.HTTPException, OSError) as error:
            raise ConnectionError(str(error)) from error
        finally:
            connection.close()

    def _check_pins(self, sock):
        if not isinstance(sock, ssl.SSLSocket):
            raise UntrustedServerError("TLS pins need an https address.")
        # The whole chain is available since Python 3.13; before that, only the server certificate.
        chain = sock.get_verified_chain() if hasattr(sock, "get_verified_chain") else [sock.getpeercert(True)]
        if not self._pins.intersection(pin_of(certificate) for certificate in chain):
            raise UntrustedServerError("The certificate of the server does not match the pinned keys.")


def pin_of(certificate_der):
    """Same value as: openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64"""
    key = x509.load_der_x509_certificate(certificate_der).public_key()
    return base64.b64encode(hashlib.sha256(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
