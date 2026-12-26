import json
import subprocess
import sys
import unittest
from pathlib import Path

from triage import triage

ROOT = Path(__file__).parent
SAMPLE = json.loads((ROOT / "examples/alert.json").read_text())


class TriageTests(unittest.TestCase):
    def test_replay_with_equivalent_offset(self):
        replay = dict(SAMPLE, timestamp="2025-01-01T07:00:00-05:00")
        case, = triage([SAMPLE, replay])
        self.assertEqual(case["deliveries"], 2)

    def test_source_is_part_of_key(self):
        self.assertEqual(len(triage([SAMPLE, dict(SAMPLE, source="other")])), 2)

    def test_collision_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "conflicting"):
            triage([SAMPLE, dict(SAMPLE, host="other")])

    def test_timeout_stays_open(self):
        case, = triage([dict(SAMPLE, reputation="timeout")])
        self.assertEqual((case["priority"], case["status"]), ("review", "open"))

    def test_high_risk_is_queued(self):
        case, = triage([dict(SAMPLE, reputation="malicious")])
        self.assertEqual((case["priority"], case["status"]), ("urgent", "open"))

    def test_invalid_fields(self):
        for changes in [dict(source_ip="bad"), dict(timestamp="2025-01-01"),
                        dict(host=" "), dict(reputation="maybe")]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                triage([dict(SAMPLE, **changes)])

    def test_cli_matches_expected_queue(self):
        result = subprocess.run([sys.executable, "triage.py", "examples/batch.json"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        actual = [(c["event"]["event_id"], c["deliveries"], c["priority"])
                  for c in json.loads(result.stdout)]
        self.assertEqual(actual, [("demo-001", 2, "review"), ("demo-002", 1, "urgent"),
                                  ("demo-003", 1, "routine")])
