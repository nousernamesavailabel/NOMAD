"""Unlocking saved passwords with a FIDO2 security key (a YubiKey or similar), as an alternative to the master password.

Uses the key's hmac-secret extension (WebAuthn calls it PRF) through Windows' own security key dialog (webauthn.dll), so
NOMAD needs no administrator rights to reach the key. Registering makes a credential that stays off the key's storage
(non-discoverable), then asks the key for a secret from that credential and a random salt. The same credential and salt
always give the same 32-byte secret, but only on that key, after a touch and its PIN. The vault turns the secret into
a key that unwraps the vault's own key (see vault.py).

The PIN is always required ("user verification"): a key gives a different secret with and without it, so asking for it
every time keeps the secret the same. It's also what stops a stolen key from unlocking NOMAD on its own.

Every call blocks until the person touches the key or cancels, so run them off the GUI thread.
"""
import base64
import os

RP_ID = "nomad.local"
ORIGIN = "https://nomad.local"
RP_NAME = "NOMAD"
SALT_BYTES = 32
TIMEOUT_MS = 120_000
CANCELLED_HRESULTS = (0x800704C7, 0x80090036)  # ERROR_CANCELLED, NTE_USER_CANCELLED


class SecurityKeyError(Exception):
    """Something to tell the person, such as a cancelled prompt or a key that can't do this."""


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(text):
    return base64.b64decode(text)


def unavailable_reason():
    """Why a security key can't be used on this computer, or None."""
    try:
        from fido2.client.windows import WindowsClient
    except Exception:  # Not Windows, or fido2 missing
        return "Security keys need Windows 10 (1903) or later and the fido2 package."
    if not WindowsClient.is_available():
        return "This version of Windows has no security key support (Windows 10 1903 or later is needed)."
    return None


def _client(window_handle):
    from fido2.client import DefaultClientDataCollector
    from fido2.client.windows import WindowsClient
    return WindowsClient(DefaultClientDataCollector(ORIGIN), handle=window_handle)


def _explain(error):
    """A SecurityKeyError for whatever fido2 or Windows raised."""
    cause = getattr(error, "cause", None) or error
    code = getattr(cause, "winerror", None) or getattr(cause, "errno", None)
    if isinstance(code, int) and (code & 0xFFFFFFFF) in CANCELLED_HRESULTS:
        return SecurityKeyError("The security key request was cancelled or timed out.")
    text = str(cause) or type(cause).__name__
    if "cancel" in text.lower():
        return SecurityKeyError("The security key request was cancelled or timed out.")
    return SecurityKeyError(f"The security key didn't answer: {text}")


def _prf_first(response):
    """The PRF (hmac-secret) output from a fido2 response, or None if the key didn't give one."""
    outputs = getattr(response, "client_extension_results", None)
    prf = getattr(outputs, "prf", None) if outputs is not None else None
    results = getattr(prf, "results", None) if prf is not None else None
    return getattr(results, "first", None) if results is not None else None


def register(name, window_handle=None):
    """Register a security key: Windows asks for it twice (create the credential, then read its secret back to check
    it works). Returns {"credential", "salt"} (base64) and "secret" (bytes, never stored)."""
    reason = unavailable_reason()
    if reason:
        raise SecurityKeyError(reason)
    from fido2.client import ClientError
    client = _client(window_handle)
    salt = os.urandom(SALT_BYTES)
    options = {
        "rp": {"id": RP_ID, "name": RP_NAME},
        "user": {"id": os.urandom(16), "name": name or "NOMAD", "displayName": name or "NOMAD"},
        "challenge": os.urandom(32),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8},
                             {"type": "public-key", "alg": -257}],
        "timeout": TIMEOUT_MS,
        "authenticatorSelection": {"authenticatorAttachment": "cross-platform", "residentKey": "discouraged",
                                   "userVerification": "required"},
        "attestation": "none",
        "hints": ["security-key"],
        # Asking for a result straight away is what turns hmac-secret on (fido2 treats an empty "prf" as not asked)
        "extensions": {"prf": {"eval": {"first": salt}}},
    }
    try:
        created = client.make_credential(options)
    except ClientError as error:
        raise _explain(error) from None
    except OSError as error:
        raise _explain(error) from None
    outputs = getattr(created, "client_extension_results", None)
    prf = getattr(outputs, "prf", None) if outputs is not None else None
    if prf is not None and getattr(prf, "enabled", None) is False:
        raise SecurityKeyError("This security key can't make the secret NOMAD needs (FIDO2 hmac-secret). Most "
                               "YubiKeys from the 5 series and Security Key series on can.")
    credential = b64(created.raw_id)
    found, secret = read_secret([{"credential": credential, "salt": b64(salt)}], window_handle)
    return {"credential": found, "salt": b64(salt), "secret": secret}


def read_secret(slots, window_handle=None):
    """Ask Windows for any of the registered keys (slots: [{"credential", "salt"}] in base64). Returns
    (credential used, its secret)."""
    reason = unavailable_reason()
    if reason:
        raise SecurityKeyError(reason)
    if not slots:
        raise SecurityKeyError("No security key is set up.")
    from fido2.client import ClientError
    from fido2.utils import websafe_encode
    client = _client(window_handle)
    by_credential = {websafe_encode(unb64(slot["credential"])): {"first": unb64(slot["salt"])} for slot in slots}
    options = {
        "challenge": os.urandom(32),
        "timeout": TIMEOUT_MS,
        "rpId": RP_ID,
        "allowCredentials": [{"type": "public-key", "id": unb64(slot["credential"])} for slot in slots],
        "userVerification": "required",
        "hints": ["security-key"],
        "extensions": {"prf": {"evalByCredential": by_credential}},
    }
    try:
        response = client.get_assertion(options).get_response(0)
    except ClientError as error:
        raise _explain(error) from None
    except OSError as error:
        raise _explain(error) from None
    if not response.response.authenticator_data.is_user_verified():
        raise SecurityKeyError("The security key didn't check its PIN, so NOMAD can't use it.")
    secret = _prf_first(response)
    if not secret:
        raise SecurityKeyError("The security key didn't give NOMAD its secret (FIDO2 hmac-secret). Windows 11, or "
                               "Windows 10 with recent updates, is needed for this.")
    return b64(response.raw_id), bytes(secret)
