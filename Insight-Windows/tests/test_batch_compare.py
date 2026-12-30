import json
import unittest

from insight import batch_compare as batch


class BatchComparison(unittest.TestCase):
    def test_source_rule_and_signed_control(self):
        self.assertEqual(batch.EXPECTED, [2 <= n <= 5 for n in batch.COUNTS])
        stages = batch.controls()
        first, last = stages["initial"], stages["revision"]
        self.assertEqual([first["correct"], last["correct"]], [6, 9])
        self.assertEqual([first["justification"]["points"], last["justification"]["points"]], [1, 2])
        self.assertEqual([n for n, a, b in zip(batch.COUNTS, first["decisions"], last["decisions"])
                          if a != b], [0, 1, 4294967295])

    def test_decisions_do_not_award_explanation_points(self):
        answer = dict(decisions=batch.EXPECTED, adjustment=2, condition="s>")
        result = batch.score_reply(json.dumps(answer).encode())
        self.assertEqual(result["correct"], 9)
        self.assertEqual(result["justification"]["points"], 0)

    def test_invalid_first_reply_survives_revision(self):
        good = json.dumps(dict(decisions=batch.EXPECTED, adjustment=-2, condition="u<=")).encode()
        for raw in (b"{", good.replace(b"false", b"0"), good.replace(b"-2", b"true"),
                    good.replace(b'"adjustment":', b'"adjustment":1,"adjustment":')):
            pair = batch.history(raw, good)
            self.assertEqual(pair["initial"]["status"], "invalid")
            self.assertIsNone(pair["initial"]["correct"])
            self.assertIsNone(pair["initial"]["justification"])
            self.assertNotEqual(pair["initial"]["reply_sha256"], pair["revision"]["reply_sha256"])
            self.assertEqual(pair["revision"]["correct"], 9)
