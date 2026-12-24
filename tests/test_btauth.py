import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from bastion import btauth


class TestGoldenVectors(unittest.TestCase):
    """Official vectors from https://www.bittensor.com/docs/guides/signed-requests"""

    def test_body_hash(self):
        self.assertEqual(hashlib.sha256(btauth.GOLDEN["body"]).hexdigest(),
                         btauth.GOLDEN["body_sha256"])

    def test_sr25519_payload_exact(self):
        g = btauth.GOLDEN
        payload = btauth.build_payload(
            scheme="sr25519", method=g["method"], target=g["target"],
            body=g["body"], nonce=g["nonce"],
            sender_ss58=g["sender_sr25519"],
            receiver_ss58=g["receiver_sr25519"])
        self.assertEqual(payload.decode(), "\n".join([
            "btauth/1", "sr25519", "POST", "/generate?stream=false",
            g["body_sha256"], "1752076800000000000",
            g["sender_sr25519"], g["receiver_sr25519"]]))
        self.assertFalse(payload.endswith(b"\n"))

    def test_ed25519_golden_signature_verifies(self):
        g = btauth.GOLDEN
        payload = btauth.build_payload(
            scheme="ed25519", method=g["method"], target=g["target"],
            body=g["body"], nonce=g["nonce"],
            sender_ss58=g["sender_ed25519"],
            receiver_ss58=g["receiver_sr25519"])
        signature = bytes.fromhex(g["ed25519_signature"].removeprefix("0x"))
        self.assertTrue(btauth.ed25519_verify(
            btauth.ss58_decode(g["sender_ed25519"]), payload, signature))
        # Tampered payload must not verify.
        self.assertFalse(btauth.ed25519_verify(
            btauth.ss58_decode(g["sender_ed25519"]), payload + b"x", signature))

    def test_unbound_receiver_is_dash(self):
        payload = btauth.build_payload(
            scheme="sr25519", method="GET", target="/x", body=b"", nonce=1,
            sender_ss58=btauth.GOLDEN["sender_sr25519"], receiver_ss58=None)
        self.assertTrue(payload.endswith(b"\n-"))


class TestSs58AndIdentity(unittest.TestCase):
    def test_ss58_roundtrip_official_addresses(self):
        for addr in (btauth.GOLDEN["sender_sr25519"],
                     btauth.GOLDEN["receiver_sr25519"],
                     btauth.GOLDEN["sender_ed25519"]):
            self.assertEqual(btauth.ss58_encode(btauth.ss58_decode(addr)), addr)

    def test_ss58_bad_checksum_rejected(self):
        addr = btauth.GOLDEN["sender_sr25519"]
        with self.assertRaises(ValueError):
            btauth.ss58_decode(addr[:-1] + ("1" if addr[-1] != "1" else "2"))

    def test_test_identity_signs_verifiable_headers(self):
        identity = btauth.TestIdentity(b"\x03" * 32)
        receiver = btauth.GOLDEN["receiver_sr25519"]
        headers = identity.sign_headers(
            method="POST", target="/generate", body=b"{}",
            receiver_ss58=receiver, nonce_ns=1752076800000000000)
        self.assertEqual(headers[btauth.HEADER_VERSION], "1")
        self.assertEqual(headers[btauth.HEADER_CRYPTO], "ed25519")
        self.assertEqual(headers[btauth.HEADER_RECEIVER], receiver)
        payload = btauth.build_payload(
            scheme="ed25519", method="POST", target="/generate", body=b"{}",
            nonce=1752076800000000000, sender_ss58=identity.ss58,
            receiver_ss58=receiver)
        signature = bytes.fromhex(
            headers[btauth.HEADER_SIGNATURE].removeprefix("0x"))
        self.assertTrue(btauth.ed25519_verify(
            identity.public_key, payload, signature))

    def test_sr25519_omits_crypto_header(self):
        headers = btauth.signed_headers(
            scheme="sr25519", sender_ss58="a", receiver_ss58="b", nonce=1,
            signature=b"\x00" * 64)
        self.assertNotIn(btauth.HEADER_CRYPTO, headers)


if __name__ == "__main__":
    unittest.main()
