import base64
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from paca_service.dpop import DPoPValidator, DPoPVerificationError


class DPoPValidatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validator = DPoPValidator(max_clock_skew_seconds=60.0)
        # Generate test RSA private key
        cls.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public_key = cls.private_key.public_key()
        
        # Build JWK representation
        public_numbers = cls.public_key.public_numbers()
        e_bytes = public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, byteorder='big')
        n_bytes = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, byteorder='big')
        cls.jwk = {
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "e": base64.urlsafe_b64encode(e_bytes).decode('utf-8').rstrip('='),
            "n": base64.urlsafe_b64encode(n_bytes).decode('utf-8').rstrip('='),
        }

    def _create_dpop_proof(self, htm="POST", htu="http://127.0.0.1:8000/v1/authorizations", iat=None, access_token=None):
        if iat is None:
            iat = int(time.time())
        payload = {
            "jti": f"proof-{time.time()}",
            "htm": htm,
            "htu": htu,
            "iat": iat,
        }
        if access_token:
            payload["ath"] = self.validator.compute_ath(access_token)
            
        headers = {
            "typ": "dpop+jwt",
            "alg": "RS256",
            "jwk": self.jwk
        }
        return jwt.encode(payload, self.private_key, algorithm="RS256", headers=headers)

    def test_valid_dpop_proof(self):
        token = "test-access-token-12345"
        proof = self._create_dpop_proof(access_token=token)
        payload = self.validator.verify_dpop_proof(
            dpop_header=proof,
            http_method="POST",
            http_url="http://127.0.0.1:8000/v1/authorizations",
            access_token=token
        )
        self.assertEqual(payload["htm"], "POST")

    def test_method_mismatch_rejected(self):
        proof = self._create_dpop_proof(htm="GET")
        with self.assertRaises(DPoPVerificationError) as ctx:
            self.validator.verify_dpop_proof(
                dpop_header=proof,
                http_method="POST",
                http_url="http://127.0.0.1:8000/v1/authorizations"
            )
        self.assertEqual(str(ctx.exception), "dpop_htm_mismatch")

    def test_uri_mismatch_rejected(self):
        proof = self._create_dpop_proof(htu="http://127.0.0.1:8000/v1/executions")
        with self.assertRaises(DPoPVerificationError) as ctx:
            self.validator.verify_dpop_proof(
                dpop_header=proof,
                http_method="POST",
                http_url="http://127.0.0.1:8000/v1/authorizations"
            )
        self.assertEqual(str(ctx.exception), "dpop_htu_mismatch")

    def test_token_hash_mismatch_rejected(self):
        proof = self._create_dpop_proof(access_token="token-A")
        with self.assertRaises(DPoPVerificationError) as ctx:
            self.validator.verify_dpop_proof(
                dpop_header=proof,
                http_method="POST",
                http_url="http://127.0.0.1:8000/v1/authorizations",
                access_token="token-B"
            )
        self.assertEqual(str(ctx.exception), "dpop_ath_mismatch")

    def test_expired_proof_rejected(self):
        proof = self._create_dpop_proof(iat=int(time.time()) - 120)
        with self.assertRaises(DPoPVerificationError) as ctx:
            self.validator.verify_dpop_proof(
                dpop_header=proof,
                http_method="POST",
                http_url="http://127.0.0.1:8000/v1/authorizations"
            )
        self.assertEqual(str(ctx.exception), "dpop_proof_expired_or_future")


    @staticmethod
    def _thumbprint(jwk):
        names = ("e", "kty", "n") if jwk["kty"] == "RSA" else ("crv", "kty", "x", "y")
        canonical = json.dumps({name: jwk[name] for name in names},
                               sort_keys=True, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode().rstrip("=")

    def _signed_proof(self, *, key=None, jwk=None, alg="RS256", **changes):
        payload = {
            "jti": "test-proof", "iat": int(time.time()),
            "htm": "POST", "htu": "https://api.example/v1/authorizations",
            "ath": self.validator.compute_ath("test-token"),
        }
        payload.update(changes)
        return jwt.encode(payload, key or self.private_key, algorithm=alg,
                          headers={"typ": "dpop+jwt", "jwk": jwk or self.jwk})

    def _bound(self, proof, *, thumbprint=None, consume=lambda *args: True,
               url="https://api.example/v1/authorizations"):
        return self.validator.verify_bound_proof(
            proof, "POST", url, access_token="test-token",
            expected_jkt=thumbprint or self._thumbprint(self.jwk),
            consume_replay=consume,
        )

    def test_rsa_binding_and_query_ignored_only_on_http_target(self):
        calls = []
        self._bound(self._signed_proof(), url="https://API.example:443/v1/authorizations?q=1",
                    consume=lambda *args: calls.append(args) or True)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:2], (self._thumbprint(self.jwk), "test-proof"))
        self.assertGreater(calls[0][2], time.time())

    def test_es256_bound_proof(self):
        key = ec.generate_private_key(ec.SECP256R1())
        jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
        self._bound(self._signed_proof(key=key, jwk=jwk, alg="ES256"),
                    thumbprint=self._thumbprint(jwk))

    def test_other_key_and_invalid_proof_never_consume_replay(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        calls = []
        callback = lambda *args: calls.append(args) or True
        with self.assertRaisesRegex(DPoPVerificationError, "dpop_key_binding_mismatch"):
            self._bound(self._signed_proof(key=key, jwk=jwk), consume=callback)
        with self.assertRaisesRegex(DPoPVerificationError, "dpop_ath_mismatch"):
            self._bound(self._signed_proof(ath="bad"), consume=callback)
        self.assertEqual(calls, [])

    def test_replay_requires_atomic_admission_and_is_fail_closed(self):
        seen = set()
        lock = Lock()
        def consume(jkt, jti, expires_at):
            with lock:
                if (jkt, jti) in seen:
                    return False
                seen.add((jkt, jti))
                return True
        proof = self._signed_proof()
        def attempt():
            try:
                self._bound(proof, consume=consume)
                return True
            except DPoPVerificationError:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _: attempt(), range(8)))
        self.assertEqual(outcomes.count(True), 1)
        def unavailable(*args):
            raise RuntimeError("storage unavailable")
        with self.assertRaisesRegex(DPoPVerificationError, "dpop_replay_store_unavailable"):
            self._bound(proof, consume=unavailable)

    def test_proof_uri_and_method_must_match_exact_path_and_method(self):
        for changes in (
            {"htm": "post"},
            {"htu": "https://api.example/v1/authorizations/"},
            {"htu": "https://api.example/v1/authorizations?q=1"},
            {"htu": "https://api.example/v1/authorizations#fragment"},
            {"htu": "https://user@api.example/v1/authorizations"},
            {"htu": "https://api.example:444/v1/authorizations"},
            {"htu": "http://api.example/v1/authorizations"},
        ):
            with self.subTest(changes=changes), self.assertRaises(DPoPVerificationError):
                self._bound(self._signed_proof(**changes))

    def test_freshness_and_jti_types_are_bounded(self):
        for changes in (
            {"iat": True}, {"iat": "123"}, {"iat": 10**1000},
            {"iat": int(time.time()) + 1000},
            {"jti": "x" * 129}, {"jti": ""}, {"jti": "x y"},
        ):
            with self.subTest(changes=changes), self.assertRaises(DPoPVerificationError):
                self._bound(self._signed_proof(**changes))

    def test_private_jwk_and_unsupported_algorithms_rejected(self):
        private_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private_key))
        with self.assertRaisesRegex(DPoPVerificationError, "private_dpop_jwk_forbidden"):
            self._bound(self._signed_proof(jwk=private_jwk))
        with self.assertRaisesRegex(DPoPVerificationError, "unsupported_dpop_algorithm"):
            self._bound(self._signed_proof(alg="RS512"))

    def test_invalid_configuration_and_missing_token_binding(self):
        for value in (False, float("nan"), float("inf"), 0, 301, 10**1000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                DPoPValidator(value)
        with self.assertRaisesRegex(DPoPVerificationError, "invalid_dpop_token_binding"):
            self._bound(self._signed_proof(), thumbprint="bad")
        with self.assertRaisesRegex(DPoPVerificationError, "dpop_access_token_required"):
            self.validator.verify_bound_proof(
                self._signed_proof(), "POST", "https://api.example/v1/authorizations",
                access_token="", expected_jkt=self._thumbprint(self.jwk),
                consume_replay=lambda *args: True,
            )

if __name__ == "__main__":
    unittest.main()
