"""Saved-password protection: Windows' DPAPI, plus an optional NOMAD master password on top.

Without a master password, secrets are encrypted with DPAPI for the current Windows account (format "v1": plain
DPAPI text from credentials.protect). With one, each secret is first encrypted with AES-256-GCM under a key derived
from the master password with scrypt, then that is wrapped with DPAPI too (format "v2:..."). Reading a v2 secret needs
both this Windows account and the master password, so other programs running as the same user can't read it.

Secrets are sealed with a random vault key, and the settings hold that key wrapped (AES-GCM) by each way of unlocking:
"wrapped" by the key made from the master password, and each of "keys" by a secret only that FIDO2 security key can
make (security_key.py), so a security key is an alternative to typing the password. Changing the password, or adding or
removing a key, only rewraps the vault key. Vaults from before this have no "wrapped": their vault key is the password
key itself (checked with "check"), and they gain "wrapped" the first time a key is added or the password changes.

There's no recovery for a forgotten master password: the only way out is to forget the saved passwords.
"""
import base64
import hashlib
import os
import threading
import time
from datetime import date

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import credentials
from .credentials import CredentialError

V2_PREFIX = "v2:"
KDF_N, KDF_R, KDF_P = 2 ** 16, 8, 1  # About 0.3 s and 64 MB per try: cheap to unlock, costly to guess at scale
KDF_MAX_MEMORY = 256 * 1024 * 1024
KEY_BYTES = 32
NONCE_BYTES = 12
ASSOCIATED_DATA = b"NOMAD saved credential v2"
CHECK_TEXT = b"NOMAD master password check"
WRAP_DATA = b"NOMAD vault key"
KEY_SLOT_INFO = b"NOMAD security key slot"
SETTINGS_FIELDS = ("kdf", "salt", "n", "r", "p", "check", "wrapped", "keys")  # Everything but lock_after
MINIMUM_LENGTH = 8
LOCK_CHOICES = [(0, "Until NOMAD closes"), (15 * 60, "After 15 minutes unused"), (60 * 60, "After 1 hour unused"),
                (4 * 60 * 60, "After 4 hours unused")]


class VaultLocked(Exception):
    """A saved secret needs the master password, which hasn't been entered (or the vault locked itself)."""


class VaultError(Exception):
    """Something the user should be told, such as a wrong master password."""


def derive_key(password, salt, n=KDF_N, r=KDF_R, p=KDF_P):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=KEY_BYTES,
                          maxmem=KDF_MAX_MEMORY)


def _seal(key, plaintext, associated=ASSOCIATED_DATA):
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, associated)


def _open(key, sealed, associated=ASSOCIATED_DATA):
    return AESGCM(key).decrypt(sealed[:NONCE_BYTES], sealed[NONCE_BYTES:], associated)


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def slot_key(secret):
    """The key that wraps the vault key for a security key, from the secret the key gave."""
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=KEY_SLOT_INFO).derive(secret)


def password_problem(password):
    """Why a new master password isn't acceptable, or None."""
    if len(password) < MINIMUM_LENGTH:
        return f"Use at least {MINIMUM_LENGTH} characters."
    if password.strip() != password:
        return "The password can't start or end with a space."
    return None


class Vault:
    """Protects and reveals saved secrets. settings is a dict persisted by its owner (the session store)."""

    def __init__(self, settings=None, save=lambda: None, clock=time.monotonic):
        self.settings = settings if settings is not None else {}
        self.save_settings = save
        self.clock = clock
        self.lock_object = threading.RLock()
        self.key = None
        self.last_used = 0.0

    # ----------------------------------------------------------------- State

    @property
    def enabled(self):
        return bool(self.settings.get("salt"))

    @property
    def lock_after(self):
        return int(self.settings.get("lock_after", 0))

    def set_lock_after(self, seconds):
        self.settings["lock_after"] = int(seconds)
        self.save_settings()

    @property
    def unlocked(self):
        with self.lock_object:
            if self.key is not None and self.lock_after and self.clock() - self.last_used > self.lock_after:
                self.key = None  # Idle too long: lock again
            return self.key is not None

    def lock(self):
        with self.lock_object:
            self.key = None

    def _key_for(self, password):
        salt = base64.b64decode(self.settings["salt"])
        return derive_key(password, salt, self.settings.get("n", KDF_N), self.settings.get("r", KDF_R),
                          self.settings.get("p", KDF_P))

    def check_password(self, password):
        """The vault key if password is the master password, else None."""
        if not self.enabled:
            return None
        password_key = self._key_for(password)
        try:
            if self.settings.get("wrapped"):
                return _open(password_key, base64.b64decode(self.settings["wrapped"]), WRAP_DATA)
            _open(password_key, base64.b64decode(self.settings["check"]))  # From before key slots
        except (InvalidTag, ValueError, KeyError):
            return None
        return password_key

    def unlock(self, password):
        """True if password is right (the vault stays unlocked until locked or idle for lock_after)."""
        key = self.check_password(password)
        if key is None:
            return False
        with self.lock_object:
            self.key = key
            self.last_used = self.clock()
        return True

    # ----------------------------------------------------------------- Secrets

    @staticmethod
    def needs_master_password(stored):
        return bool(stored) and stored.startswith(V2_PREFIX)

    def protect(self, secret):
        """Encrypt a secret for storing. Raises VaultLocked if the master password is needed first."""
        if not self.enabled:
            return credentials.protect(secret)
        with self.lock_object:
            if not self.unlocked:
                raise VaultLocked()
            self.last_used = self.clock()
            sealed = _seal(self.key, secret.encode("utf-8"))
        return V2_PREFIX + credentials.protect(base64.b64encode(sealed).decode("ascii"))

    def reveal(self, stored):
        """Decrypt a stored secret. Raises VaultLocked (needs the master password) or CredentialError (unreadable)."""
        if not self.needs_master_password(stored):
            return credentials.unprotect(stored)
        wrapped = credentials.unprotect(stored[len(V2_PREFIX):])
        with self.lock_object:
            if not self.unlocked:
                raise VaultLocked()
            self.last_used = self.clock()
            key = self.key
        try:
            return _open(key, base64.b64decode(wrapped)).decode("utf-8")
        except (InvalidTag, ValueError):
            raise CredentialError("This saved password was protected with a different master password. Enter it "
                                  "again.") from None

    # ----------------------------------------------------------------- Setting, changing and removing

    def _reencrypt(self, sessions, reveal_with, protect_with):
        """Re-encrypt every session's saved secrets. Ones that can't be read (another account's) are cleared.
        Returns how many were cleared."""
        cleared = 0
        for session in sessions:
            for field in ("saved_password", "saved_passphrase"):
                stored = getattr(session, field)
                if not stored:
                    continue
                try:
                    setattr(session, field, protect_with(reveal_with(stored)))
                except (CredentialError, VaultLocked):
                    setattr(session, field, "")
                    cleared += 1
        return cleared

    def set_password(self, sessions, new_password, current_password=None):
        """Turn the master password on, or change it. Turning it on re-encrypts every saved secret under a new vault
        key; changing it only rewraps the vault key, so security keys keep working. Returns how many unreadable secrets
        were cleared. Raises VaultError for a wrong current password or an unacceptable new one."""
        problem = password_problem(new_password)
        if problem:
            raise VaultError(problem)
        with self.lock_object:
            cleared = 0
            changing = self.enabled
            if changing:
                vault_key = self.check_password(current_password or "")
                if vault_key is None:
                    raise VaultError("The current master password isn't right.")
            else:
                vault_key = os.urandom(KEY_BYTES)

                def protect_new(secret):
                    return V2_PREFIX + credentials.protect(_b64(_seal(vault_key, secret.encode("utf-8"))))

                cleared = self._reencrypt(sessions, credentials.unprotect, protect_new)
            salt = os.urandom(16)
            password_key = derive_key(new_password, salt)
            self.settings.pop("check", None)
            if not changing:
                self.settings.pop("keys", None)
            self.settings.update({"kdf": "scrypt", "salt": _b64(salt), "n": KDF_N, "r": KDF_R, "p": KDF_P,
                                  "wrapped": _b64(_seal(password_key, vault_key, WRAP_DATA))})
            self.key = vault_key
            self.last_used = self.clock()
        self.save_settings()
        return cleared

    def remove_password(self, sessions, current_password):
        """Turn the master password off (secrets go back to Windows-account protection only)."""
        with self.lock_object:
            key = self.check_password(current_password)
            if key is None:
                raise VaultError("The master password isn't right.")
            self.key, self.last_used = key, self.clock()
            cleared = self._reencrypt(sessions, self.reveal, credentials.protect)
            for name in SETTINGS_FIELDS:
                self.settings.pop(name, None)
            self.key = None
        self.save_settings()
        return cleared

    def forget_everything(self, sessions):
        """For a forgotten master password: clear every saved secret and turn the master password off."""
        with self.lock_object:
            count = 0
            for session in sessions:
                for field in ("saved_password", "saved_passphrase"):
                    if getattr(session, field):
                        setattr(session, field, "")
                        count += 1
            for name in SETTINGS_FIELDS:
                self.settings.pop(name, None)
            self.key = None
        self.save_settings()
        return count

    # ----------------------------------------------------------------- Security keys

    @property
    def security_keys(self):
        """The registered security keys: [{"name", "credential", "salt", "wrapped", "added"}]."""
        return list(self.settings.get("keys") or [])

    def add_security_key(self, name, credential, salt, secret):
        """Let a security key unlock the vault too. Needs the vault unlocked (VaultLocked otherwise), since the vault
        key is what gets wrapped. Registering the same key again replaces it."""
        with self.lock_object:
            if not self.enabled:
                raise VaultError("Set a master password first: a security key is another way to unlock it.")
            if not self.unlocked:
                raise VaultLocked()
            if not self.settings.get("wrapped"):
                # From before key slots, the vault key is the password key itself: wrap it with itself
                self.settings["wrapped"] = _b64(_seal(self.key, self.key, WRAP_DATA))
                self.settings.pop("check", None)
            slot = {"name": name, "credential": credential, "salt": salt,
                    "wrapped": _b64(_seal(slot_key(secret), self.key, WRAP_DATA)), "added": date.today().isoformat()}
            self.settings["keys"] = [key for key in self.security_keys if key["credential"] != credential] + [slot]
            self.last_used = self.clock()
        self.save_settings()

    def remove_security_key(self, credential):
        with self.lock_object:
            keys = [key for key in self.security_keys if key["credential"] != credential]
            if keys:
                self.settings["keys"] = keys
            else:
                self.settings.pop("keys", None)
        self.save_settings()

    def rename_security_key(self, credential, name):
        with self.lock_object:
            self.settings["keys"] = [{**key, "name": name} if key["credential"] == credential else key
                                     for key in self.security_keys]
        self.save_settings()

    def unlock_with_security_key(self, credential, secret):
        """True if secret (from the key with this credential) unwraps the vault key."""
        slot = next((key for key in self.security_keys if key["credential"] == credential), None)
        if slot is None:
            return False
        try:
            vault_key = _open(slot_key(secret), base64.b64decode(slot["wrapped"]), WRAP_DATA)
        except (InvalidTag, ValueError):
            return False
        with self.lock_object:
            self.key = vault_key
            self.last_used = self.clock()
        return True
