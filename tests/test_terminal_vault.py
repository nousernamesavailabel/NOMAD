import pytest

from nomad.terminal import credentials
from nomad.terminal.credentials import CredentialError
from nomad.terminal.sessions import SSH, Session, SessionStore
from nomad.terminal.transports import Prompter, SshTransport
from nomad.terminal.vault import V2_PREFIX, Vault, VaultError, VaultLocked


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def store(tmp_path):
    store = SessionStore(str(tmp_path / "sessions.json"))
    store.put(Session("a", SSH, "10.0.0.1", saved_password=credentials.protect("alpha")))
    store.put(Session("b", SSH, "10.0.0.2", saved_passphrase=credentials.protect("bravo")))
    store.put(Session("c", SSH, "10.0.0.3"))
    return store


def secrets(store):
    return [(session.saved_password, session.saved_passphrase) for session in store.sessions]


def test_without_a_master_password_it_is_plain_dpapi(store):
    vault = store.vault
    assert not vault.enabled
    stored = vault.protect("secret")
    assert not stored.startswith(V2_PREFIX) and credentials.unprotect(stored) == "secret"
    assert vault.reveal(store.sessions[0].saved_password) == "alpha"


def test_setting_a_master_password_reencrypts_everything(store, tmp_path):
    vault = store.vault
    assert vault.set_password(store.sessions, "correct horse") == 0
    store.save()
    for password, passphrase in secrets(store):
        for value in (password, passphrase):
            assert not value or value.startswith(V2_PREFIX)
    # Undoing the Windows (DPAPI) layer alone gives only the master-password-encrypted form, not the password
    stored = store.sessions[0].saved_password
    inner = credentials.unprotect(stored[len(V2_PREFIX):])
    assert inner != "alpha" and "alpha" not in inner
    assert vault.reveal(store.sessions[0].saved_password) == "alpha"  # Still unlocked after setting it

    reopened = SessionStore(str(tmp_path / "sessions.json"))
    assert reopened.vault.enabled and not reopened.vault.unlocked
    assert "salt" in reopened.vault.settings and "correct horse" not in (tmp_path / "sessions.json").read_text()
    with pytest.raises(VaultLocked):
        reopened.vault.reveal(reopened.sessions[1].saved_passphrase)
    with pytest.raises(VaultLocked):
        reopened.vault.protect("new")
    assert not reopened.vault.unlock("wrong password")
    assert reopened.vault.unlock("correct horse")
    assert reopened.vault.reveal(reopened.sessions[1].saved_passphrase) == "bravo"
    assert reopened.vault.reveal(reopened.vault.protect("new")) == "new"


def test_change_and_remove(store):
    vault = store.vault
    vault.set_password(store.sessions, "first password")
    with pytest.raises(VaultError, match="current master password"):
        vault.set_password(store.sessions, "second password", "not it")
    vault.set_password(store.sessions, "second password", "first password")
    vault.lock()
    assert not vault.unlock("first password") and vault.unlock("second password")
    assert vault.reveal(store.sessions[0].saved_password) == "alpha"
    with pytest.raises(VaultError):
        vault.remove_password(store.sessions, "first password")
    vault.remove_password(store.sessions, "second password")
    assert not vault.enabled
    assert credentials.unprotect(store.sessions[0].saved_password) == "alpha"


def test_weak_passwords_are_refused(store):
    for weak in ("short", " padded password "):
        with pytest.raises(VaultError):
            store.vault.set_password(store.sessions, weak)


def test_forgetting_everything(store):
    store.vault.set_password(store.sessions, "correct horse")
    assert store.vault.forget_everything(store.sessions) == 2
    assert not store.vault.enabled and secrets(store) == [("", ""), ("", ""), ("", "")]


def test_idle_lock():
    clock = Clock()
    vault = Vault(clock=clock)
    vault.set_password([], "correct horse")
    vault.set_lock_after(60)
    stored = vault.protect("x")
    clock.now += 50
    assert vault.reveal(stored) == "x"  # Using it keeps it unlocked
    clock.now += 50
    assert vault.unlocked
    clock.now += 61
    assert not vault.unlocked
    with pytest.raises(VaultLocked):
        vault.reveal(stored)


def test_secret_from_another_master_password_is_reported():
    first, second = Vault(), Vault()
    first.set_password([], "correct horse")
    second.set_password([], "battery staple")
    with pytest.raises(CredentialError, match="different master password"):
        second.reveal(first.protect("x"))


class UnlockingPrompter(Prompter):
    def __init__(self, vault, password):
        self.vault, self.password, self.asked = vault, password, 0

    def unlock_vault(self):
        self.asked += 1
        return self.password is not None and self.vault.unlock(self.password)


def test_transport_asks_to_unlock_and_falls_back(store):
    store.vault.set_password(store.sessions, "correct horse")
    store.vault.lock()
    session = store.sessions[0]
    prompter = UnlockingPrompter(store.vault, "correct horse")
    transport = SshTransport(session, prompter)
    transport.vault = store.vault
    assert transport.reveal(session.saved_password) == "alpha" and prompter.asked == 1
    store.vault.lock()
    declined = UnlockingPrompter(store.vault, None)
    transport = SshTransport(session, declined)
    transport.vault = store.vault
    assert transport.reveal(session.saved_password) is None and declined.asked == 1  # Then it asks for the password
    assert transport.reveal("") is None


# ----------------------------------------------------------------- Security keys (FIDO2 hmac-secret as another unlock)

KEY_SECRET = b"\x11" * 32


def with_key(vault, credential="Y3JlZA==", secret=KEY_SECRET):
    vault.add_security_key("YubiKey", credential, "c2FsdA==", secret)


def test_security_key_unlocks_instead_of_the_password(store, tmp_path):
    vault = store.vault
    vault.set_password(store.sessions, "correct horse")
    with_key(vault)
    store.save()
    reopened = SessionStore(str(tmp_path / "sessions.json"))
    assert [key["name"] for key in reopened.vault.security_keys] == ["YubiKey"]
    assert not reopened.vault.unlock_with_security_key("Y3JlZA==", b"\x22" * 32)  # Another key's secret
    assert not reopened.vault.unlock_with_security_key("b3RoZXI=", KEY_SECRET)  # A credential never registered
    assert not reopened.vault.unlocked
    assert reopened.vault.unlock_with_security_key("Y3JlZA==", KEY_SECRET)
    assert reopened.vault.reveal(reopened.sessions[0].saved_password) == "alpha"
    reopened.vault.lock()
    assert reopened.vault.unlock("correct horse")  # The password still works too
    assert KEY_SECRET.hex() not in (tmp_path / "sessions.json").read_text()


def test_adding_a_key_needs_the_vault_unlocked_and_a_master_password(store):
    vault = store.vault
    with pytest.raises(VaultError):
        with_key(vault)
    vault.set_password(store.sessions, "correct horse")
    vault.lock()
    with pytest.raises(VaultLocked):
        with_key(vault)


def test_changing_the_password_keeps_keys_working(store):
    vault = store.vault
    vault.set_password(store.sessions, "first password")
    with_key(vault)
    vault.set_password(store.sessions, "second password", "first password")
    vault.lock()
    assert vault.unlock_with_security_key("Y3JlZA==", KEY_SECRET)
    assert vault.reveal(store.sessions[1].saved_passphrase) == "bravo"
    vault.lock()
    assert not vault.unlock("first password") and vault.unlock("second password")


def test_removing_keys_and_the_password(store):
    vault = store.vault
    vault.set_password(store.sessions, "correct horse")
    with_key(vault, "a2V5MQ==")
    with_key(vault, "a2V5Mg==")
    with_key(vault, "a2V5Mg==")  # Registering again replaces it
    assert len(vault.security_keys) == 2
    vault.rename_security_key("a2V5Mg==", "Spare")
    assert [key["name"] for key in vault.security_keys] == ["YubiKey", "Spare"]
    vault.remove_security_key("a2V5MQ==")
    vault.lock()
    assert not vault.unlock_with_security_key("a2V5MQ==", KEY_SECRET)
    assert vault.unlock_with_security_key("a2V5Mg==", KEY_SECRET)
    vault.remove_password(store.sessions, "correct horse")
    assert not vault.enabled and vault.security_keys == []
    vault.set_password(store.sessions, "correct horse")
    assert vault.security_keys == []  # A new master password starts with no keys


def test_forgetting_everything_drops_keys(store):
    store.vault.set_password(store.sessions, "correct horse")
    with_key(store.vault)
    store.vault.forget_everything(store.sessions)
    assert store.vault.security_keys == [] and not store.vault.enabled


def test_vault_from_before_key_slots_keeps_working():
    """A vault saved by older NOMAD: its secrets are sealed with the password key itself, checked by "check"."""
    import base64
    import os
    from nomad.terminal import vault as vault_module
    salt = os.urandom(16)
    password_key = vault_module.derive_key("correct horse", salt)
    settings = {"kdf": "scrypt", "salt": base64.b64encode(salt).decode(), "n": vault_module.KDF_N,
                "r": vault_module.KDF_R, "p": vault_module.KDF_P,
                "check": base64.b64encode(vault_module._seal(password_key, vault_module.CHECK_TEXT)).decode()}
    old = Vault(dict(settings))
    old.key = password_key
    stored = old.protect("legacy")

    vault = Vault(settings)
    assert not vault.unlock("wrong password") and vault.unlock("correct horse")
    assert vault.reveal(stored) == "legacy"
    with_key(vault)  # Adding a key wraps the old key, so old secrets stay readable
    assert "wrapped" in settings and "check" not in settings
    vault.lock()
    assert vault.unlock("correct horse") and vault.reveal(stored) == "legacy"
    vault.lock()
    assert vault.unlock_with_security_key("Y3JlZA==", KEY_SECRET) and vault.reveal(stored) == "legacy"
    vault.set_password([], "new password", "correct horse")
    vault.lock()
    assert vault.unlock("new password") and vault.reveal(stored) == "legacy"


class FakeWindowsClient:
    """Stands in for fido2's WindowsClient: records the requests, answers like a key with hmac-secret."""
    calls = []
    verified = True

    def __init__(self, collector, handle=None):
        self.handle = handle

    @staticmethod
    def is_available():
        return True

    def make_credential(self, options):
        from types import SimpleNamespace
        FakeWindowsClient.calls.append(("make", options))
        return SimpleNamespace(raw_id=b"credential-id",
                               client_extension_results=SimpleNamespace(prf=SimpleNamespace(enabled=True)))

    def get_assertion(self, options):
        from types import SimpleNamespace
        import hashlib
        FakeWindowsClient.calls.append(("get", options))
        (salts,) = options["extensions"]["prf"]["evalByCredential"].values()
        secret = hashlib.sha256(b"device" + salts["first"]).digest()
        response = SimpleNamespace(
            raw_id=b"credential-id",
            response=SimpleNamespace(authenticator_data=SimpleNamespace(is_user_verified=lambda: self.verified)),
            client_extension_results=SimpleNamespace(prf=SimpleNamespace(results=SimpleNamespace(first=secret))))
        return SimpleNamespace(get_response=lambda index: response)


@pytest.fixture
def fake_fido(monkeypatch):
    pytest.importorskip("fido2")
    import fido2.client.windows
    FakeWindowsClient.calls, FakeWindowsClient.verified = [], True
    monkeypatch.setattr(fido2.client.windows, "WindowsClient", FakeWindowsClient)
    return FakeWindowsClient


def test_registering_and_reading_a_security_key(fake_fido, store):
    from nomad.terminal import security_key
    registered = security_key.register("YubiKey 5")
    make, check = fake_fido.calls
    assert make[1]["authenticatorSelection"]["userVerification"] == "required"
    assert make[1]["authenticatorSelection"]["residentKey"] == "discouraged"  # Nothing stored on the key
    assert check[1]["userVerification"] == "required" and check[1]["rpId"] == security_key.RP_ID
    store.vault.set_password(store.sessions, "correct horse")
    store.vault.add_security_key("YubiKey 5", registered["credential"], registered["salt"], registered["secret"])
    store.vault.lock()
    credential, secret = security_key.read_secret(store.vault.security_keys)
    assert credential == registered["credential"] and secret == registered["secret"]
    assert store.vault.unlock_with_security_key(credential, secret)


def test_a_key_that_skips_its_pin_is_refused(fake_fido):
    from nomad.terminal import security_key
    fake_fido.verified = False
    with pytest.raises(security_key.SecurityKeyError, match="PIN"):
        security_key.read_secret([{"credential": "Y3JlZA==", "salt": "c2FsdA=="}])


def test_registering_turns_hmac_secret_on(fake_fido):
    """fido2's Windows client only turns hmac-secret on for a "prf" input it finds truthy: an empty one isn't."""
    from fido2.ctap2.extensions import AuthenticatorExtensionsPRFInputs
    from nomad.terminal import security_key
    security_key.register("YubiKey")
    (_, make), _ = fake_fido.calls
    assert AuthenticatorExtensionsPRFInputs.from_dict(make["extensions"]["prf"])
