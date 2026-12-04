"""Testes baseados em tempo real: podem oscilar em máquinas muito carregadas."""

import unittest

from timeleak.attack import recover_secret
from timeleak.detector import LEAK, detect_leak
from timeleak.targets import build_targets

ALPHABET = b"abcdefghijklmnopqrstuvwxyz0123456789"


class TestDetector(unittest.TestCase):
    def test_detects_vulnerable_loop(self):
        t = build_targets(amplify_ns=2000)["loop"]
        report = detect_leak(t.check, b"s3cr3t42", samples=5000, seed=1)
        self.assertEqual(report.verdict, LEAK)

    def test_hmac_is_not_flagged_as_definite_leak(self):
        t = build_targets()["hmac"]
        report = detect_leak(t.check, b"s3cr3t42", samples=20000, seed=1)
        self.assertNotEqual(report.verdict, LEAK)

    def test_attack_recovers_secret_from_vulnerable_loop(self):
        t = build_targets(amplify_ns=5000)["loop"]
        secret = b"k7q2m9x1"
        for attempt in range(3):  # tolera um ruído ocasional do SO
            got = recover_secret(lambda g: t.check(secret, g), len(secret), ALPHABET, reps=60, seed=attempt)
            if got == secret:
                return
        self.fail("o segredo não foi recuperado em 3 tentativas")


if __name__ == "__main__":
    unittest.main()
