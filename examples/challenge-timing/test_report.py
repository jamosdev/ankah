import unittest
from report import summarize


class Reports(unittest.TestCase):
    def test_unsuccessful_trials_are_retained_in_denominator(self):
        rows = [{'cpu': .25, 'mode': 'webcrypto', 'success': True, 'accepted_proof_ms': 20},
                {'cpu': .25, 'mode': 'webcrypto', 'success': True, 'accepted_proof_ms': 40},
                {'cpu': .25, 'mode': 'webcrypto', 'success': False, 'timeout': True}]
        result, = summarize(rows)
        self.assertEqual((result['trials'], result['successes'], result['timeouts']), (3, 2, 1))
        self.assertEqual((result['conditional_p50_ms'], result['conditional_p95_ms'], result['conditional_max_ms']), (20, 40, 40))
        self.assertTrue(result['simulation'])

    def test_no_success_has_no_percentiles(self):
        result, = summarize([{'cpu': 1.0, 'mode': 'wasm-worker', 'success': False}])
        self.assertIsNone(result['conditional_p50_ms'])
        self.assertIsNone(result['conditional_max_ms'])


if __name__ == '__main__':
    unittest.main()
