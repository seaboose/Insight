"""Only the bundled archive is model evidence. Temporary events below are invented."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from insight import blind, timer_compare as timer
from insight.blind_events import local_request


def synthetic_archive(root, *, weights="a"*64, **settings):
    limits = dict(blind.read_manifest(blind.DEFAULT_TRIAL)["settings"], model="synthetic-test", **settings)
    manifest = blind.prepare(root, limits)
    events = root / "events"
    events.mkdir()
    for number, slot in enumerate(manifest["slots"]):
        for index, stage in enumerate(blind.STAGES):
            task = blind.revision_packet(root, slot) if index else blind.packet(root, slot)
            request_id = f"{2*number + index:032x}"
            request = dict(type="local.request", model=limits["model"], model_sha256=weights,
                           request_id=request_id, request_sha256=blind.digest(local_request(task, limits["model"])))
            expression = "now >= deadline" if index else "now > deadline"
            raw = blind.canonical(dict(outcome="submitted", expression=expression, citations=[],
                                       reason="Synthetic test only."))
            end = dict(type="local.completed", input_tokens=1, output_tokens=1, tool_calls=0,
                       done_reason="stop", reply_chunks=[raw[i:i+64].hex() for i in range(0,len(raw),64)])
            stream = blind.canonical(request) + b"\n" + blind.canonical(end) + b"\n"
            (events / f"{slot}-{stage}.jsonl").write_bytes(stream)
            usage = dict(session=slot, model=limits["model"], effort=limits["effort"], calls=1,
                         tool_calls=0, elapsed_ms=1, input_tokens=1, output_tokens=1, reasoning_tokens=None,
                         budget_status="enforced", runner_receipt_sha256=sha256(stream).hexdigest(),
                         provenance=f"Synthetic. Request {request_id}. Model SHA-256 {weights}.")
            blind.submit(root,slot,stage,raw,usage)
        blind.seal(root,slot)
    report = blind.report(root)
    blind.write_once(root/"report-receipt.json", dict(protocol="report-receipt/1",sha256=blind.digest(report),
                                                     seal=report["pair_seal_sha256"]))


class TimerComparison(unittest.TestCase):
    def test_retained_model_and_fixed_key(self):
        result = timer.compare()
        self.assertEqual(result["comparisons"], [])
        self.assertIsNone(result["synthetic_controls"])
        self.assertEqual([row["expected"] for row in result["inputs"]], [False, True, True]*3)
        baseline = result["baseline"]
        self.assertEqual(baseline["model"], "qwen3:8b")
        self.assertEqual(baseline["recorded_elapsed_ms"], 5157)
        self.assertIsNone(baseline["inference_peak_bytes"])
        self.assertEqual(set(baseline["builds"]), {"plain", "encoded"})
        for build in baseline["builds"].values():
            self.assertEqual(build["changed"], [])
            for stage in build["stages"].values():
                self.assertEqual(stage["predictions"], [True, True, False]*3)
                self.assertEqual(stage["passed"], 3)
                self.assertEqual(stage["justification"]["points"], 1)
                self.assertTrue(stage["reason"])
                self.assertEqual(stage["wrong"], [0,2,3,5,6,8])

    def test_unscored_is_distinct_from_wrong(self):
        controls = timer.controls(timer.load_case())
        self.assertEqual(controls["changed"], [1,4,7])
        self.assertEqual(controls["initial"]["status"], "wrong")
        self.assertEqual(controls["revision"]["status"], "correct")
        for key, status in (("timeout","timed_out"), ("invalid","invalid"), ("abstention","abstained")):
            self.assertEqual(controls[key]["status"], status)
            self.assertIsNone(controls[key]["passed"])
            self.assertIsNone(timer.disagreement(controls[key], controls["initial"]))

    def test_unsealed_invalid_is_not_a_timeout_or_model_result(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "answer.json"
        case = timer.load_case()
        for raw in (b"{", b"{}", b"x"*601, blind.canonical(dict(outcome="timed_out", reason="Late.",
                                                               expression=None, citations=[]))):
            path.write_bytes(raw)
            self.assertEqual(timer.inspect_reply(case, "plain", path)["result"]["status"], "invalid")
        path.write_bytes(blind.canonical(dict(outcome="submitted", reason="Fixture.",
                                             expression="now > deadline", citations=[4])))
        result = timer.compare(reply=("plain", path))
        self.assertEqual(result["unsealed"]["result"]["passed"], 6)
        self.assertEqual(result["comparisons"], [])

    def test_synthetic_disagreement_and_changed_event(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        synthetic_archive(root)
        pair = timer.compare([root])["comparisons"][0]
        self.assertEqual(pair["archive"]["model"], "synthetic-test")
        self.assertNotIn("justification", pair["archive"]["builds"]["plain"]["stages"]["initial"])
        for build, differences in pair["disagreements"].items():
            self.assertEqual(differences["initial"], list(range(9)))
            self.assertEqual(differences["revision"], [0,2,3,5,6,8])
            self.assertEqual(pair["archive"]["builds"][build]["changed"], [1,4,7])
        next((root/"events").glob("*.jsonl")).write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "event log"):
            timer.compare([root])

    def test_duplicate_archive_is_not_a_second_model(self):
        with self.assertRaisesRegex(ValueError, "Reused request"):
            timer.compare([blind.DEFAULT_TRIAL])

    def test_different_settings_or_relabelled_weights_rejected(self):
        for options, reason in ((dict(max_seconds_per_stage=121), "settings"),
                                (dict(weights=timer.compare()["baseline"]["model_sha256"]), "weights")):
            with self.subTest(reason=reason), TemporaryDirectory() as folder:
                synthetic_archive(Path(folder), **options)
                with self.assertRaisesRegex(ValueError, reason):
                    timer.compare([Path(folder)])
