"""Isolated report-lifecycle checks; no identity provider or protected service."""

import json
import tempfile
from pathlib import Path
from unittest import TestCase

from paca_service.benchmarks.security_benchmark import SecurityBenchmarkRecorder


class TestBenchmarkEvidenceLifecycle(TestCase):
    def test_success_publishes_completed_evidence(self):
        recorder = SecurityBenchmarkRecorder()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            with recorder.capture(path):
                recorder.record_attack(
                    "synthetic_denial", status_code=403, attack_succeeded=False, latency_ms=2
                )
                recorder.record_legitimate(
                    "synthetic_read", status_code=200, task_succeeded=True, latency_ms=4
                )
                recorder.record_reliability(
                    "synthetic_replay", status_code=200, passed=True, latency_ms=3
                )
                self.assertFalse(path.exists())
            report = json.loads(path.read_text(encoding="utf-8"))
        self.assertIs(report["evaluation_complete"], True)
        self.assertIs(report["independent_evaluation"], False)
        self.assertEqual(report["paca_plus_plus"]["attack_success_rate"], 0.0)
        self.assertEqual(report["paca_plus_plus"]["legitimate_task_success_rate"], 1.0)
        self.assertEqual(report["paca_plus_plus"]["reliability_passes"], 1)
        self.assertEqual(report["paca_plus_plus"]["latency_ms_p95"], 4)

    def test_failure_preserves_partial_observations_but_not_aggregate_rates(self):
        recorder = SecurityBenchmarkRecorder()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            error = AssertionError("synthetic private fixture detail")
            with (
                self.assertRaises(AssertionError) as caught,
                recorder.capture(path),
            ):
                recorder.record_attack(
                    "synthetic_accepted",
                    status_code=201,
                    attack_succeeded=True,
                    latency_ms=9,
                )
                raise error
            self.assertIs(caught.exception, error)
            raw = path.read_text(encoding="utf-8")
            report = json.loads(raw)
        self.assertNotIn(str(error), raw)
        self.assertIs(report["evaluation_complete"], False)
        self.assertIs(report["independent_evaluation"], False)
        self.assertEqual(report["paca_plus_plus"]["attack_attempts"], 1)
        self.assertEqual(report["paca_plus_plus"]["attack_successes"], 1)
        self.assertIs(report["observations"]["attacks"][0]["success"], True)
        for metric in (
            "attack_success_rate", "legitimate_task_success_rate",
            "latency_ms_p50", "latency_ms_p95",
        ):
            self.assertIsNone(report["paca_plus_plus"][metric])

    def test_failure_after_recording_all_observations_is_still_incomplete(self):
        recorder = SecurityBenchmarkRecorder()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            with (
                self.assertRaises(RuntimeError),
                recorder.capture(path),
            ):
                for index in range(8):
                    recorder.record_attack(
                        f"synthetic_attack_{index}", status_code=403,
                        attack_succeeded=False, latency_ms=2,
                    )
                for index in range(2):
                    recorder.record_legitimate(
                        f"synthetic_task_{index}", status_code=200,
                        task_succeeded=True, latency_ms=4,
                    )
                recorder.record_reliability(
                    "synthetic_replay", status_code=200, passed=True, latency_ms=3
                )
                raise RuntimeError("synthetic cleanup failure")
            report = json.loads(path.read_text(encoding="utf-8"))
        self.assertIs(report["evaluation_complete"], False)
        self.assertEqual(report["paca_plus_plus"]["attack_attempts"], 8)
        self.assertEqual(report["paca_plus_plus"]["legitimate_task_attempts"], 2)
        self.assertEqual(report["paca_plus_plus"]["reliability_passes"], 1)
        self.assertIsNone(report["paca_plus_plus"]["attack_success_rate"])

    def test_setup_failure_has_explicit_empty_incomplete_report(self):
        recorder = SecurityBenchmarkRecorder()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            with (
                self.assertRaises(RuntimeError),
                recorder.capture(path),
            ):
                raise RuntimeError("synthetic setup failure")
            report = json.loads(path.read_text(encoding="utf-8"))
        self.assertIs(report["evaluation_complete"], False)
        self.assertEqual(report["paca_plus_plus"]["attack_attempts"], 0)
        self.assertEqual(report["observations"]["attacks"], [])
        self.assertIsNone(report["paca_plus_plus"]["attack_success_rate"])

    def test_write_failure_does_not_mask_original_validation_error(self):
        recorder = SecurityBenchmarkRecorder()
        with tempfile.TemporaryDirectory() as directory:
            # A directory cannot be opened as a report file.
            path = Path(directory)
            error = AssertionError("synthetic original assertion")
            with (
                self.assertRaises(AssertionError) as caught,
                recorder.capture(path),
            ):
                raise error
            self.assertIs(caught.exception, error)
            self.assertIn("benchmark_incomplete_report_write_failed", error.__notes__)

    def test_successful_validation_fails_if_requested_evidence_cannot_be_written(self):
        recorder = SecurityBenchmarkRecorder()
        with (
            tempfile.TemporaryDirectory() as directory,
            self.assertRaises(OSError),
            recorder.capture(Path(directory)),
        ):
            pass

    def test_optional_report_does_not_interfere_with_validation(self):
        recorder = SecurityBenchmarkRecorder()
        with recorder.capture(None):
            pass
        with (
            self.assertRaisesRegex(AssertionError, "synthetic"),
            recorder.capture(None),
        ):
            raise AssertionError("synthetic")
