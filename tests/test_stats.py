import math
import unittest

from timeleak.stats import percentile, welch_t


class TestStats(unittest.TestCase):
    def test_welch_known_value(self):
        # médias 3 e 4, variâncias 2,5 -> denominador 1 -> t = -1
        self.assertAlmostEqual(welch_t([1, 2, 3, 4, 5], [2, 3, 4, 5, 6]), -1.0)

    def test_welch_identical_samples(self):
        self.assertEqual(welch_t([1, 2, 3], [1, 2, 3]), 0.0)

    def test_welch_zero_variance_different_means(self):
        self.assertTrue(math.isinf(welch_t([1, 1, 1], [2, 2, 2])))

    def test_percentile(self):
        self.assertEqual(percentile([1, 2, 3, 4, 5], 0.5), 3)
        self.assertEqual(percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertEqual(percentile([7], 0.9), 7)


if __name__ == "__main__":
    unittest.main()
