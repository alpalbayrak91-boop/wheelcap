"""Unit and regression tests for wheelcap.etag_quota_guard."""

from __future__ import annotations

import ast
import hashlib
import inspect
import random
import unittest
from typing import Any

from wheelcap.etag_quota_guard import (
    EtagConditionalCache,
    PyPIQuotaSpendGuard,
    is_strong_etag,
    parse_retry_after_seconds,
    wheelcap_etag_quota_gate_bps,
)


class TestEtagQuotaGuard(unittest.TestCase):
    def test_strong_vs_weak_etag(self) -> None:
        self.assertTrue(is_strong_etag('"sha256-abc123"'))
        self.assertTrue(is_strong_etag('""'))
        self.assertTrue(is_strong_etag('  "valid-tag"  '))
        self.assertFalse(is_strong_etag('W/"sha256-abc123"'))
        self.assertFalse(is_strong_etag('w/"sha256-abc123"'))
        self.assertFalse(is_strong_etag("unquoted"))
        self.assertFalse(is_strong_etag('""'[:-1]))
        self.assertFalse(is_strong_etag(None))  # type: ignore[arg-type]

    def test_b2_etag_injection_and_rfc9110_etagc(self) -> None:
        crlf = chr(13) + chr(10)
        self.assertFalse(is_strong_etag('"a", "b"'))
        self.assertFalse(is_strong_etag('"a"' + crlf + 'X-Injected: "1"'))
        self.assertFalse(is_strong_etag('"a"' + chr(10) + 'X-Injected: "1"'))
        self.assertFalse(is_strong_etag('"a"' + chr(0) + '"b"'))
        self.assertFalse(is_strong_etag('"ab"cd"'))
        self.assertFalse(is_strong_etag('"a b"'))
        self.assertFalse(is_strong_etag(crlf + '"valid"' + crlf))
        self.assertFalse(is_strong_etag('"del' + chr(0x7F) + 'char"'))
        self.assertTrue(is_strong_etag('"obs-' + chr(0xA0) + '-ok"'))

    def test_parse_retry_after_seconds(self) -> None:
        self.assertEqual(parse_retry_after_seconds("45", max_backoff_sec=120), 45)
        self.assertEqual(parse_retry_after_seconds(" 45" + chr(9), max_backoff_sec=120), 45)
        self.assertEqual(parse_retry_after_seconds("999", max_backoff_sec=120), 120)
        self.assertEqual(parse_retry_after_seconds("invalid", max_backoff_sec=120), 0)
        self.assertEqual(parse_retry_after_seconds(None, max_backoff_sec=120), 0)

    def test_b1_retry_after_fail_closed(self) -> None:
        self.assertEqual(parse_retry_after_seconds(chr(0x00B2)), 0)
        self.assertEqual(parse_retry_after_seconds(chr(0x06F1) + chr(0x06F2)), 0)
        self.assertEqual(parse_retry_after_seconds(chr(0x0660) + chr(0x0661)), 0)
        self.assertEqual(parse_retry_after_seconds("+10"), 0)
        self.assertEqual(parse_retry_after_seconds("-10"), 0)
        self.assertEqual(parse_retry_after_seconds("10" + chr(13) + chr(10)), 0)
        self.assertEqual(parse_retry_after_seconds("10", max_backoff_sec=True), 0)  # type: ignore[arg-type]
        self.assertEqual(parse_retry_after_seconds("10", max_backoff_sec=False), 0)  # type: ignore[arg-type]
        self.assertEqual(parse_retry_after_seconds("10", max_backoff_sec=float("nan")), 0)  # type: ignore[arg-type]
        self.assertEqual(parse_retry_after_seconds("10", max_backoff_sec=float("inf")), 0)  # type: ignore[arg-type]
        self.assertEqual(parse_retry_after_seconds("10", max_backoff_sec=-1), 0)

    def test_conditional_cache_200_then_304(self) -> None:
        cache = EtagConditionalCache()
        url = "https://pypi.org/pypi/wheelcap/json"
        payload = b'{"info": {"name": "wheelcap", "version": "2.0.0"}}'
        digest = hashlib.sha256(payload).hexdigest()

        self.assertEqual(cache.build_request_headers(url), {})
        art1 = cache.record_response(url, 200, '"etag-v1"', payload, expected_sha256=digest)
        self.assertEqual(art1.sha256_hex, digest)
        self.assertEqual(cache.misses_200, 1)
        self.assertEqual(cache.hits_304, 0)

        self.assertEqual(cache.build_request_headers(url), {"If-None-Match": '"etag-v1"'})
        art2 = cache.record_response(url, 304, None, b"", expected_sha256=digest)
        self.assertEqual(art2.payload_bytes, payload)
        self.assertEqual(cache.hits_304, 1)

        art3 = cache.record_response(url, 304, '"etag-v1"', b"", expected_sha256=digest.upper())
        self.assertEqual(art3.payload_bytes, payload)
        self.assertEqual(cache.hits_304, 2)

    def test_weak_etag_not_cached_for_304(self) -> None:
        cache = EtagConditionalCache()
        url = "https://files.pythonhosted.org/packages/sample.whl"
        payload = b"wheel-binary-content"
        cache.record_response(url, 200, 'W/"weak-1"', payload)
        self.assertEqual(cache.build_request_headers(url), {})
        with self.assertRaises(ValueError):
            cache.record_response(url, 304, None, b"")

    def test_b4_record_response_strict_validation_and_304_invalidation(self) -> None:
        cache = EtagConditionalCache()
        url = "https://pypi.org/pypi/demo/json"
        payload = b"wheel-bytes"
        digest = hashlib.sha256(payload).hexdigest()

        with self.assertRaises(TypeError):
            cache.record_response(url, True, '"e1"', payload)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            cache.record_response(url, 200, '"e1"', "abc")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cache.record_response(url, 200, '"e1"', payload, expected_sha256=12345)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cache.record_response(url, 200, '"e1"', payload, expected_sha256="not-hex")

        buf = bytearray(b"hello")
        art = cache.record_response("https://pypi.org/ba", 200, '"ba-1"', buf)
        buf[0] = ord("X")
        self.assertEqual(art.payload_bytes, b"hello")

        cache.record_response(url, 200, '"strong-1"', payload, expected_sha256=digest)
        with self.assertRaises(ValueError):
            cache.record_response(url, 304, 'W/"weak-override"', b"", expected_sha256=digest)
        self.assertEqual(cache.build_request_headers(url), {})

        cache.record_response(url, 200, '"strong-2"', payload, expected_sha256=digest)
        with self.assertRaises(ValueError):
            cache.record_response(url, 304, '"strong-3"', b"", expected_sha256=digest)
        self.assertEqual(cache.build_request_headers(url), {})

        cache.record_response(url, 200, '"strong-4"', payload, expected_sha256=digest)
        with self.assertRaises(ValueError):
            cache.record_response(url, 304, '"strong-4"', b"unexpected")

        cache.record_response(url, 200, 'W/"weak-new"', b"new-payload")
        self.assertEqual(cache.build_request_headers(url), {})

    def test_b3_quota_spend_guard_rejects_bool_and_nan(self) -> None:
        with self.assertRaises(TypeError):
            PyPIQuotaSpendGuard(budget_bytes=True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            PyPIQuotaSpendGuard(budget_bytes=1000, max_requests=True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            PyPIQuotaSpendGuard(budget_bytes=float("nan"))  # type: ignore[arg-type]

        guard = PyPIQuotaSpendGuard(budget_bytes=1000, max_requests=10)
        self.assertFalse(guard.can_admit(float("nan")))  # type: ignore[arg-type]
        self.assertFalse(guard.can_admit(True))  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            guard.step(100, float("nan"))  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            guard.step(float("nan"), 10)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            guard.step(True, 0)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            guard.step(10, True)  # type: ignore[arg-type]
        self.assertEqual(guard.spent_bytes, 0)
        self.assertEqual(guard.completed_requests, 0)
        self.assertTrue(guard.step(100, 50))
        self.assertEqual(guard.spent_bytes, 50)
        self.assertEqual(guard.completed_requests, 1)

    def test_quota_spend_guard_zero_overage_invariant(self) -> None:
        rng = random.Random(20261201)
        for _ in range(200):
            budget = rng.randint(50_000, 500_000)
            guard = PyPIQuotaSpendGuard(budget_bytes=budget, max_requests=50)
            for _ in range(80):
                worst = rng.randint(10_000, 65_536)
                actual = 512 if rng.random() < 0.85 else worst
                guard.step(worst, actual)
                self.assertLessEqual(guard.spent_bytes, guard.budget_bytes)
                self.assertLessEqual(guard.completed_requests, guard.max_requests)

    def test_zero_assert_in_module_ast(self) -> None:
        import wheelcap.etag_quota_guard as mod

        tree = ast.parse(inspect.getsource(mod))
        asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(len(asserts), 0)

    def test_pure_ast_gate_and_hostile_probes(self) -> None:
        fn = wheelcap_etag_quota_gate_bps
        self.assertEqual(fn.__code__.co_names, ())
        tree = ast.parse(inspect.getsource(fn))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        self.assertEqual(len(calls), 0)

        self.assertEqual(fn(60, 60, 60, 60, 60), 6000)
        self.assertEqual(fn(80, 80, 80, 80, 80), 27300)
        self.assertEqual(fn(99, 100, 98, 99, 99), 54941)
        self.assertEqual(fn(100, 100, 100, 100, 100), 56600)
        self.assertEqual(fn(-1, 80, 80, 80, 80), -29800)
        self.assertEqual(fn(59, 80, 80, 80, 80), -26800)

        dunders = 0

        class EvilInt(int):
            def __lt__(self, other: Any) -> bool:
                nonlocal dunders
                dunders += 1
                return True

            def __eq__(self, other: Any) -> bool:
                nonlocal dunders
                dunders += 1
                return True

        for pos in range(5):
            args: list[Any] = [80, 80, 80, 80, 80]
            args[pos] = EvilInt(80)
            self.assertEqual(fn(*args), -29800)
        self.assertEqual(dunders, 0)


if __name__ == "__main__":
    unittest.main()
