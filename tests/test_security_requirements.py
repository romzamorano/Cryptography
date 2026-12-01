"""
Security requirements of the final delivery, one test class per requirement:

  * Correct AEAD usage                       -> TestCorrectAEADUsage
  * Proper nonce handling                    -> TestNonceHandling
  * AAD protection                           -> TestAADProtection
  * Signature verification before decryption -> TestSignatureVerificationBeforeDecryption
  * Secure key storage                       -> TestSecureKeyStorage
  * Fail-closed behavior                     -> TestFailClosed
  * Input validation                         -> TestInputValidation
  * Canonicalization                         -> TestCanonicalization

Many of these properties are also covered by the other test files; this file gathers
the evidence for each requirement in one place.
"""
import base64
import json
import os
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import vault.crypto_module as crypto_module
from vault.app import VaultApp, sanitize_filename
from vault.crypto_module import (CAPSULE_SIZE, NONCE_SIZE, P256_POINT_SIZE, TAG_SIZE,
                                 SecureEncryptionModule, _canonical_json)
from vault.errors import (AccessDeniedError, ContainerFormatError, IntegrityError, KeystoreAuthError,
                          KeystoreExistsError, KeystoreFormatError, ReplayError, SignatureError,
                          TrustStoreError, VaultError)
from vault.keystore import DEFAULT_ITERATIONS, SecureKeyStore
from vault.trust_store import validate_name

TEST_ITERATIONS = 1000


def _read(path) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _flip(b64: str, index: int = 0) -> str:
    raw = bytearray(base64.b64decode(b64))
    raw[index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


class _CryptoBase(unittest.TestCase):
    """Alice signs, Bob and Carol are recipients."""

    def setUp(self):
        self.vault = SecureEncryptionModule()
        self.bob = ec.generate_private_key(ec.SECP256R1())
        self.carol = ec.generate_private_key(ec.SECP256R1())
        self.sign_priv, self.sign_pub = SecureEncryptionModule.generate_signing_keypair()
        self.plaintext = b"Board minutes: the merger is approved."
        self.recipients = [{"id": "Bob", "public_key": self.bob.public_key()},
                           {"id": "Carol", "public_key": self.carol.public_key()}]
        self.package = self.encrypt()

    def encrypt(self, plaintext=None, filename="minutes.txt"):
        return self.vault.encrypt_file(plaintext if plaintext is not None else self.plaintext,
                                       self.recipients, filename, signer_private_key=self.sign_priv)

    def load(self):
        return json.loads(self.package)

    def resign(self, container: dict) -> bytes:
        """Signs a modified container with Alice's REAL key, to reach the layers behind the signature."""
        container["signature"] = base64.b64encode(
            self.sign_priv.sign(self.vault._signed_digest(container))).decode("ascii")
        return json.dumps(container).encode("utf-8")

    def bob_decrypts(self, data):
        return self.vault.decrypt_file(data, self.bob, None, self.sign_pub)


class _AesGcmSpy:
    """Wraps AESGCM to record every key used (without changing its behavior)."""

    def __init__(self):
        self.keys = []
        real = crypto_module.AESGCM

        def recording_aesgcm(key):
            self.keys.append(bytes(key))
            return real(key)

        recording_aesgcm.generate_key = real.generate_key
        self.patch = mock.patch.object(crypto_module, "AESGCM", recording_aesgcm)


# ---------------------------------------------------------------------------
class TestCorrectAEADUsage(_CryptoBase):

    def test_round_trip_for_every_recipient(self):
        self.assertEqual(self.bob_decrypts(self.package), self.plaintext)
        self.assertEqual(self.vault.decrypt_file(self.package, self.carol, None, self.sign_pub), self.plaintext)

    def test_algorithm_and_tag_size(self):
        c = self.load()
        self.assertEqual(c["metadata"]["algorithm"], "AES-256-GCM")
        self.assertEqual(len(base64.b64decode(c["tag"])), TAG_SIZE)          # 128-bit tag
        self.assertEqual(len(base64.b64decode(c["ciphertext"])), len(self.plaintext))
        self.assertNotIn(self.plaintext, self.package)

    def test_every_aes_key_is_256_bits(self):
        spy = _AesGcmSpy()
        with spy.patch:
            data = self.encrypt()
            self.bob_decrypts(data)
        self.assertTrue(spy.keys)
        self.assertTrue(all(len(k) == 32 for k in spy.keys))

    def test_authentication_failure_never_returns_plaintext(self):
        c = self.load()
        c["ciphertext"] = _flip(c["ciphertext"])
        result = None
        with self.assertRaises(IntegrityError):
            result = self.bob_decrypts(self.resign(c))          # signature valid, AES-GCM tag fails
        self.assertIsNone(result)

    def test_wrong_tag_rejected(self):
        c = self.load()
        c["tag"] = _flip(c["tag"], TAG_SIZE - 1)
        with self.assertRaises(IntegrityError):
            self.bob_decrypts(self.resign(c))


class TestNonceHandling(_CryptoBase):

    def test_nonce_is_96_bits_and_never_repeats(self):
        nonces = set()
        for _ in range(50):
            nonce = base64.b64decode(json.loads(self.encrypt())["nonce"])
            self.assertEqual(len(nonce), NONCE_SIZE)
            nonces.add(nonce)
        self.assertEqual(len(nonces), 50)

    def test_fresh_file_key_per_file(self):
        """Each DEK encrypts exactly one file, so a (key, nonce) pair can never repeat."""
        spy = _AesGcmSpy()
        with spy.patch:
            self.encrypt()
            first = list(spy.keys)
            self.encrypt()
            second = spy.keys[len(first):]
        # The file key is the last AES key used in each encryption (after wrapping it per recipient)
        self.assertNotEqual(first[-1], second[-1])

    def test_wrap_nonces_and_ephemeral_keys_unique_per_recipient(self):
        capsules = [base64.b64decode(r["encrypted_key"]) for r in self.load()["recipients"]]
        self.assertTrue(all(len(c) == CAPSULE_SIZE for c in capsules))
        points = {c[:P256_POINT_SIZE] for c in capsules}
        wrap_nonces = {c[P256_POINT_SIZE:P256_POINT_SIZE + NONCE_SIZE] for c in capsules}
        self.assertEqual(len(points), len(capsules))
        self.assertEqual(len(wrap_nonces), len(capsules))

    def test_nonce_of_wrong_length_rejected(self):
        c = self.load()
        c["nonce"] = base64.b64encode(os.urandom(8)).decode()
        with self.assertRaises(ContainerFormatError):
            self.bob_decrypts(self.resign(c))


class TestAADProtection(_CryptoBase):
    """The header is authenticated by AES-GCM itself: even with a valid signature
    (the sender re-signs), changing any header value breaks decryption."""

    def test_header_fields_bound_to_ciphertext(self):
        edits = {
            "filename": lambda c: c["metadata"].update(filename="other.txt"),
            "timestamp": lambda c: c["metadata"].update(timestamp=c["metadata"]["timestamp"] + 1),
            "recipient_label": lambda c: c["recipients"][1].update(id="Mallory"),
        }
        for name, edit in edits.items():
            with self.subTest(field=name):
                c = self.load()
                edit(c)
                with self.assertRaises(IntegrityError):
                    self.bob_decrypts(self.resign(c))

    def test_ciphertext_moved_to_another_header_rejected(self):
        """Swapping the encrypted body between two packages fails: the AAD differs."""
        other = json.loads(self.encrypt(b"another file", filename="other.txt"))
        c = self.load()
        for field in ("nonce", "ciphertext", "tag"):
            c[field] = other[field]
        with self.assertRaises(IntegrityError):
            self.bob_decrypts(self.resign(c))

    def test_keystore_header_is_aad(self):
        tmp = tempfile.mkdtemp()
        try:
            ks = SecureKeyStore(iterations=TEST_ITERATIONS, min_iterations=TEST_ITERATIONS)
            path = os.path.join(tmp, "k.json")
            ks.encrypt_and_save_key(self.bob, "a long and private passphrase", "Bob", "P-256", path)
            with open(path) as f:
                data = json.load(f)
            data["metadata"]["status"] = "retired"
            with open(path, "w") as f:
                json.dump(data, f)
            with self.assertRaises(KeystoreAuthError):
                ks.load_and_decrypt_key(path, "a long and private passphrase")
        finally:
            shutil.rmtree(tmp)


class TestSignatureVerificationBeforeDecryption(_CryptoBase):

    def test_no_key_unwrapping_when_signature_fails(self):
        c = self.load()
        c["ciphertext"] = _flip(c["ciphertext"])
        with mock.patch.object(self.vault, "_ecies_decrypt_key") as unwrap, \
                mock.patch.object(crypto_module, "AESGCM") as aesgcm:
            with self.assertRaises(SignatureError):
                self.bob_decrypts(json.dumps(c).encode())
            unwrap.assert_not_called()
            aesgcm.assert_not_called()

    def test_wrong_sender_key_rejected_before_decryption(self):
        _, eve_pub = SecureEncryptionModule.generate_signing_keypair()
        with mock.patch.object(self.vault, "_ecies_decrypt_key") as unwrap:
            with self.assertRaises(SignatureError):
                self.vault.decrypt_file(self.package, self.bob, None, eve_pub)
            unwrap.assert_not_called()

    def test_app_does_not_unlock_private_key_for_forged_package(self):
        """In the application, a forged package is rejected before asking the keystore for the key."""
        tmp = tempfile.mkdtemp()
        try:
            app = VaultApp(os.path.join(tmp, "home"), TEST_ITERATIONS, TEST_ITERATIONS)
            for name in ("Alice", "Bob"):
                app.create_user(name, f"{name.lower()} long passphrase")
            app.import_contact("Alice", app.bundle_path("Bob"))
            app.import_contact("Bob", app.bundle_path("Alice"))
            src = os.path.join(tmp, "f.txt")
            with open(src, "wb") as f:
                f.write(b"data")
            package = app.send_file("Alice", "alice long passphrase", src, ["Bob"])
            c = json.loads(_read(package))
            c["ciphertext"] = _flip(c["ciphertext"])
            with open(package, "w") as f:
                json.dump(c, f)
            with mock.patch.object(app.keystore, "unlocked_key") as unlock:
                with self.assertRaises(SignatureError):
                    app.receive_file("Bob", "bob long passphrase", package, "Alice")
                unlock.assert_not_called()
        finally:
            shutil.rmtree(tmp)


class TestSecureKeyStorage(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.ks = SecureKeyStore(iterations=TEST_ITERATIONS, min_iterations=TEST_ITERATIONS)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.path = os.path.join(self.dir, "alice.json")
        self.password = "a long and private passphrase"
        self.ks.encrypt_and_save_key(self.key, self.password, "Alice", "P-256", self.path)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_private_key_never_stored_in_plaintext(self):
        stored = _read(self.path)
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        der = self.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        scalar = self.key.private_numbers().private_value.to_bytes(32, "big")
        for secret in (pem, der, scalar, b"PRIVATE KEY", base64.b64encode(der)):
            self.assertNotIn(secret, stored)
        self.assertNotIn(self.password.encode(), stored)

    def test_production_kdf_parameters(self):
        default = SecureKeyStore()
        self.assertEqual(default.iterations, DEFAULT_ITERATIONS)
        self.assertGreaterEqual(DEFAULT_ITERATIONS, 600_000)
        kdf = json.loads(_read(self.path))["kdf_parameters"]
        self.assertEqual(kdf["algorithm"], "PBKDF2HMAC-SHA256")
        self.assertEqual(len(base64.b64decode(kdf["salt"])), 16)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_owner_only_permissions(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_wrong_password_and_no_overwrite(self):
        with self.assertRaises(KeystoreAuthError):
            self.ks.load_and_decrypt_key(self.path, "not the right passphrase")
        with self.assertRaises(KeystoreExistsError):
            self.ks.encrypt_and_save_key(ec.generate_private_key(ec.SECP256R1()), self.password,
                                         "Alice", "P-256", self.path)
        recovered = self.ks.load_and_decrypt_key(self.path, self.password)
        self.assertEqual(recovered.private_numbers().private_value, self.key.private_numbers().private_value)


class TestFailClosed(unittest.TestCase):
    """Any failure stops the flow: nothing is written, nothing is recorded, nothing is assumed."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.app = VaultApp(os.path.join(self.dir, "home"), TEST_ITERATIONS, TEST_ITERATIONS)
        for name in ("Alice", "Bob"):
            self.app.create_user(name, f"{name.lower()} long passphrase")
        self.app.import_contact("Alice", self.app.bundle_path("Bob"))
        self.app.import_contact("Bob", self.app.bundle_path("Alice"))
        src = os.path.join(self.dir, "report.txt")
        with open(src, "wb") as f:
            f.write(b"quarterly report")
        self.package = self.app.send_file("Alice", "alice long passphrase", src, ["Bob"])

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def receive(self, password="bob long passphrase", sender="Alice"):
        return self.app.receive_file("Bob", password, self.package, sender)

    def inbox(self):
        return os.listdir(self.app.inbox_dir("Bob"))

    def test_failures_write_nothing_and_record_nothing(self):
        attempts = {
            "wrong_password": lambda: self.receive(password="wrong passphrase!!"),
            "wrong_sender": lambda: self.receive(sender="Bob"),
        }
        for name, attempt in attempts.items():
            with self.subTest(case=name):
                with self.assertRaises(VaultError):
                    attempt()
                self.assertEqual(self.inbox(), [])
                self.assertFalse(self.app.replay_guard("Bob").seen)
        self.assertTrue(os.path.exists(self.receive()))          # the genuine package still works

    def test_corrupted_replay_cache_blocks_instead_of_disabling(self):
        with open(os.path.join(self.app.user_dir("Bob"), "replay_cache.json"), "w") as f:
            f.write("{corrupted")
        with self.assertRaises(ReplayError):
            self.receive()
        self.assertEqual(self.inbox(), [])

    def test_corrupted_trust_store_blocks(self):
        with open(os.path.join(self.app.user_dir("Bob"), "contacts.json"), "w") as f:
            f.write("[]")
        with self.assertRaises(TrustStoreError):
            self.receive()
        self.assertEqual(self.inbox(), [])

    def test_unknown_version_or_algorithm_rejected(self):
        data = json.loads(_read(self.package))
        for edit in (lambda c: c.update(version=7), lambda c: c["metadata"].update(algorithm="AES-128-CBC")):
            c = json.loads(json.dumps(data))
            edit(c)
            with self.assertRaises(ContainerFormatError):
                self.app.vault.parse_container(json.dumps(c).encode())

    def test_missing_key_material_denies_access(self):
        vault = self.app.vault
        alice_sign_pub = self.app.public_key("Alice", "signing")
        with self.assertRaises(SignatureError):
            vault.decrypt_file(_read(self.package), ec.generate_private_key(ec.SECP256R1()), None, None)
        with self.assertRaises(AccessDeniedError):
            vault.decrypt_file(_read(self.package), ec.generate_private_key(ec.SECP256R1()),
                               None, alice_sign_pub)


class TestInputValidation(_CryptoBase):

    def test_malformed_packages(self):
        for data in (b"", b"not json", b"\xff\xfe", b"[]", self.package[:100], b'{"a":1,"a":2}'):
            with self.subTest(data=data[:20]):
                with self.assertRaises(ContainerFormatError):
                    self.bob_decrypts(data)

    def test_malformed_capsule(self):
        c = self.load()
        c["recipients"][0]["encrypted_key"] = base64.b64encode(b"\x04" + os.urandom(CAPSULE_SIZE - 1)).decode()
        with self.assertRaises(ContainerFormatError):            # random point: not on the curve
            self.bob_decrypts(self.resign(c))

    def test_invalid_names(self):
        for bad in ("../x", "a/b", "", ".hidden", "x" * 65, "Bob Smith"):
            with self.subTest(name=bad):
                with self.assertRaises(TrustStoreError):
                    validate_name(bad)

    def test_oversized_keystore_rejected(self):
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "big.json")
            with open(path, "w") as f:
                f.write(" " * (100 * 1024))
            with self.assertRaises(KeystoreFormatError):
                SecureKeyStore().load_and_decrypt_key(path, "whatever passphrase")
        finally:
            shutil.rmtree(tmp)


class TestCanonicalization(_CryptoBase):

    def test_reformatted_package_still_verifies(self):
        """Key order, indentation and escaping of the stored JSON do not matter..."""
        c = self.load()
        variants = [
            json.dumps(c).encode(),                                             # compact
            json.dumps(c, indent=8).encode(),                                   # other indentation
            json.dumps(dict(reversed(list(c.items())))).encode(),               # other key order
            json.dumps(c, ensure_ascii=False, separators=(" ,", " : ")).encode("utf-8"),
        ]
        for data in variants:
            with self.subTest(variant=data[:30]):
                self.assertEqual(self.bob_decrypts(data), self.plaintext)

    def test_but_any_value_change_breaks_it(self):
        """...while changing a single character of a value does."""
        c = self.load()
        c["metadata"]["filename"] = "minutes.txT"
        with self.assertRaises(SignatureError):
            self.bob_decrypts(json.dumps(c).encode())

    def test_canonical_json_is_deterministic(self):
        a = {"b": 1, "a": {"y": [1, 2], "x": "ñ"}}
        b = {"a": {"x": "ñ", "y": [1, 2]}, "b": 1}
        self.assertEqual(_canonical_json(a), _canonical_json(b))
        self.assertEqual(_canonical_json(a), b'{"a":{"x":"\\u00f1","y":[1,2]},"b":1}')

    def test_non_ascii_file_name_round_trip(self):
        data = self.encrypt(filename="reporte_año_2026.txt")
        reformatted = json.dumps(json.loads(data), ensure_ascii=False, indent=1).encode("utf-8")
        self.assertEqual(self.bob_decrypts(reformatted), self.plaintext)

    def test_ambiguous_representations_rejected(self):
        cases = {
            "duplicated_key": lambda raw: raw.replace(b'"format": "SDDV"', b'"format": "SDDV", "format": "SDDV"', 1),
        }
        for name, transform in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ContainerFormatError):
                    self.bob_decrypts(transform(self.package))
        edits = {
            "version_as_string": lambda c: c.update(version="6"),
            "version_as_bool": lambda c: c.update(version=True),
            "base64_with_newline": lambda c: c.update(nonce=c["nonce"][:8] + "\n" + c["nonce"][8:]),
            "compressed_ephemeral_point": lambda c: c["recipients"][0].update(encrypted_key=base64.b64encode(
                b"\x02" + base64.b64decode(c["recipients"][0]["encrypted_key"])[1:]).decode()),
        }
        for name, edit in edits.items():
            with self.subTest(case=name):
                c = self.load()
                edit(c)
                with self.assertRaises(ContainerFormatError):
                    self.bob_decrypts(self.resign(c))

    def test_one_fingerprint_per_key_whatever_the_encoding(self):
        pub = self.bob.public_key()
        from_pem = serialization.load_pem_public_key(pub.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        from_der = serialization.load_der_public_key(pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        from_point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint))
        fps = {SecureEncryptionModule.key_fingerprint(k) for k in (pub, from_pem, from_der, from_point)}
        self.assertEqual(len(fps), 1)

    def test_reformatted_keystore_still_unlocks(self):
        tmp = tempfile.mkdtemp()
        try:
            ks = SecureKeyStore(iterations=TEST_ITERATIONS, min_iterations=TEST_ITERATIONS)
            path = os.path.join(tmp, "k.json")
            ks.encrypt_and_save_key(self.bob, "a long and private passphrase", "Bob", "P-256", path)
            data = json.loads(_read(path))
            with open(path, "w") as f:
                json.dump(dict(reversed(list(data.items()))), f, indent=1)
            ks.load_and_decrypt_key(path, "a long and private passphrase")
        finally:
            shutil.rmtree(tmp)

    def test_output_file_names_have_one_safe_spelling(self):
        for spelling in ("../../evil.txt", "..\\..\\evil.txt", "/tmp/evil.txt", ".evil.txt", "dir/sub/evil.txt"):
            with self.subTest(name=spelling):
                self.assertEqual(sanitize_filename(spelling), "evil.txt")


if __name__ == "__main__":
    unittest.main()
