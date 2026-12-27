"""Exercise per-provider OAuth backoff without a live identity provider."""
import unittest
from concurrent.futures import ThreadPoolExecutor

import httpx

from paca_service.service_tokens import ClientCredentialsTokenProvider, TokenProviderUnavailable


class ServiceTokenOutageTests(unittest.TestCase):
    def provider(self, handler, now):
        client = httpx.Client(transport=httpx.MockTransport(handler))
        self.addCleanup(client.close)
        return ClientCredentialsTokenProvider(
            "https://identity.example.test/token", "fixture-client", "fixture-secret",
            client=client, clock=lambda: now[0],
        )

    def test_cold_failure_concurrent_callers_share_one_attempt(self):
        now = [100.0]
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(429)

        provider = self.provider(handler, now)

        def denied(_index):
            with self.assertRaises(TokenProviderUnavailable):
                provider.get_token()

        with ThreadPoolExecutor(max_workers=12) as executor:
            list(executor.map(denied, range(48)))
        self.assertEqual(len(calls), 1)
        now[0] = 104.99
        with self.assertRaisesRegex(TokenProviderUnavailable, "oauth_token_retry_backoff"):
            provider.get_token()
        self.assertEqual(len(calls), 1)
        now[0] = 105.0
        denied(0)
        self.assertEqual(len(calls), 2)

    def test_valid_cache_survives_outage_but_expired_token_is_never_returned(self):
        now = [100.0]
        calls = []

        def handler(request):
            calls.append(request)
            if len(calls) == 1:
                return httpx.Response(200, json={
                    "access_token": "first", "token_type": "Bearer", "expires_in": 10,
                })
            if len(calls) == 2:
                return httpx.Response(403)
            return httpx.Response(200, json={
                "access_token": "second", "token_type": "Bearer", "expires_in": 10,
            })

        provider = self.provider(handler, now)
        self.assertEqual(provider.get_token(), "first")
        now[0] = 109.0
        self.assertEqual(provider.get_token(), "first")
        now[0] = 110.0
        with self.assertRaisesRegex(TokenProviderUnavailable, "oauth_token_retry_backoff"):
            provider.get_token()
        self.assertEqual(len(calls), 2)
        now[0] = 114.0
        self.assertEqual(provider.get_token(), "second")
        self.assertEqual(len(calls), 3)

    def test_backoff_caps_and_success_resets_failure_history(self):
        now = [100.0]
        calls = []
        available = [False]

        def handler(request):
            calls.append(request)
            if available[0]:
                return httpx.Response(200, json={
                    "access_token": "restored", "token_type": "Bearer", "expires_in": 10,
                })
            return httpx.Response(503)

        provider = self.provider(handler, now)
        for index, delay in enumerate((5, 10, 20, 40, 80, 160, 300, 300), 1):
            with self.assertRaisesRegex(TokenProviderUnavailable, "endpoint_rejected_request"):
                provider.get_token()
            now[0] += delay - 0.01
            with self.assertRaisesRegex(TokenProviderUnavailable, "oauth_token_retry_backoff"):
                provider.get_token()
            self.assertEqual(len(calls), index)
            now[0] += 0.01

        available[0] = True
        self.assertEqual(provider.get_token(), "restored")
        available[0] = False
        now[0] += 10
        with self.assertRaises(TokenProviderUnavailable):
            provider.get_token()
        self.assertEqual(len(calls), 10)
        now[0] += 5
        available[0] = True
        self.assertEqual(provider.get_token(), "restored")
        self.assertEqual(len(calls), 11)
