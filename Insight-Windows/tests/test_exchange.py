"""Exercise both producers through the installed module's public command."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from insight.exchange import check_observation, run, save_new
from insight.records import read_document


APP = Path(__file__).resolve().parents[1]
EXAMPLES = APP.parent / "examples"
COUNTER = EXAMPLES / "02-offline"
LEGACY = EXAMPLES / "02-surge-handoff"


class Exchange(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.folder / "reading.json"
        self.source.write_bytes((COUNTER / "reading.json").read_bytes())
        self.file = COUNTER / "counter.txt"
        self.record = json.loads(self.source.read_bytes())
        self.target = self.folder / "review.json"
        self.options = []

    def invoke(self, *args, reject=False):
        command = [sys.executable, "-E", "-B", "-m", "insight", "observe",
                   self.source, self.file, *self.options, *args]
        run = subprocess.run(command, cwd=APP, capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 2 if reject else 0, run.stderr)
        if reject:
            self.assertEqual(run.stdout, b"")
            self.assertNotIn(b"Traceback", run.stderr)
            return
        self.assertEqual(run.stderr, b"")
        return json.loads(run.stdout)

    def export(self, digest, reject=False):
        return self.invoke("--reviewed", digest, "--finding", "Range inspected.",
                           "--limitations", "Only these bytes.", "--export", self.target, reject=reject)

    def round_trip(self, comparison):
        preview = self.invoke()
        self.assertEqual(preview["comparison"], comparison)
        self.assertFalse(self.target.exists())
        digest = preview["observation_sha256"]
        result = self.export(digest)
        self.assertEqual(result, self.invoke("--verify", self.target))
        self.assertEqual(result["observation"], preview["observation"])
        # A consumer can recheck the finding without importing the application.
        payload = json.loads(self.target.read_bytes())
        expected = payload.pop("record_sha256")
        canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.assertEqual(sha256(canonical.encode()).hexdigest(), expected)
        return preview

    def test_standard_input_needs_no_collector_adapter(self):
        args = SimpleNamespace(observation=self.source, artifact=self.file, surge_row=None,
                               export=None, verify=None, reviewed=None, finding=None, limitations=None)
        with patch.dict(sys.modules, {"insight.surge_exchange": None, "insight.investigation": None}):
            self.assertEqual(run(args)["comparison"], "different")
        self.assertFalse(self.target.exists())

    def test_legacy_input_requires_explicit_selection(self):
        self.source = LEGACY / "observation.jsonl"
        self.file = LEGACY / "lab_module_v2.dll"
        self.invoke(reject=True)
        self.assertFalse(self.target.exists())

    def test_legacy_identity_and_coverage(self):
        from insight.surge_exchange import as_byte_observation

        data = (LEGACY / "lab_module_v2.dll").read_bytes()
        rows = (LEGACY / "observation.jsonl").read_bytes().splitlines()
        first, second = map(json.loads, rows[:2])
        cases = [
            ("different module", [first, dict(second, module_sha256="0"*64)]),
            ("same identity, different metadata", [first, dict(first, scenario="another")]),
            ("missing bytes", [dict(first, memory_status="failed", observed_hex=None, observed_sha256=None)]),
            ("wrong reference location", [dict(first, range_rva=first["range_rva"] + 1)]),
        ]
        for name, records in cases:
            with self.subTest(case=name):
                self.source.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
                with self.assertRaises(ValueError):
                    as_byte_observation(self.source, data, 1)
        self.assertFalse(self.target.exists())

    def test_counter_single_variable(self):
        for observed, expected in (("3037", "equal"), ("3038", "different")):
            with self.subTest(observed=observed):
                reading = dict(self.record, observed=observed)
                self.source.write_text(json.dumps(reading), encoding="utf-8")
                preview = self.invoke()
                self.assertEqual(preview["observation"], reading)
                self.assertEqual(preview["comparison"], expected)
                self.assertFalse(self.target.exists())

    def test_plain_text_counter_and_exclusive_output(self):
        preview = self.round_trip("different")
        self.assertEqual(preview["observation"], self.record)
        original = self.target.read_bytes()
        self.export(preview["observation_sha256"], reject=True)
        self.assertEqual(self.target.read_bytes(), original)
        self.assertEqual(self.source.read_bytes(), (COUNTER / "reading.json").read_bytes())

    def test_recorded_collector_range_maps_to_the_original_file(self):
        self.source = LEGACY / "observation.jsonl"
        self.file = LEGACY / "lab_module_v2.dll"
        self.options = ["--surge-row", "1"]
        observation = self.round_trip("equal")["observation"]
        self.assertEqual(observation["offset"], 1040)
        self.assertEqual(self.file.read_bytes()[1040:1049].hex(), observation["observed"])
        self.assertEqual(observation["producer"], "surge")
        self.options = ["--surge-row", "7"]
        self.invoke(reject=True)
        self.source = self.folder / "duplicate.jsonl"
        first = (LEGACY / "observation.jsonl").read_bytes().splitlines()[0]
        self.source.write_bytes(first + b"\n" + first)
        self.options = ["--surge-row", "1"]
        self.invoke(reject=True)
        changed = json.loads(first)
        changed["module_size"] += 1
        self.source.write_text(json.dumps(changed), encoding="utf-8")
        self.invoke(reject=True)

    def test_review_is_bound_to_the_current_record(self):
        digest = self.invoke()["observation_sha256"]
        self.export(digest)
        original = self.target.read_bytes()
        prior = self.target
        self.target = self.folder / "new.json"
        for change in (dict(revision=3), dict(id="other"), dict(observed="3039"), dict(producer="other")):
            with self.subTest(change=change):
                self.source.write_text(json.dumps(self.record | change), encoding="utf-8")
                self.export(digest, reject=True)
                self.invoke("--verify", prior, reject=True)
                self.assertFalse(self.target.exists())
        self.assertEqual(prior.read_bytes(), original)

    def test_changed_file_and_tampered_finding(self):
        self.export(self.invoke()["observation_sha256"])
        changed = self.folder / "copy.txt"
        changed.write_bytes(b"Counter=07\n")
        self.file = changed
        self.invoke("--verify", self.target, reject=True)
        self.file = COUNTER / "counter.txt"
        original = json.loads(self.target.read_bytes())
        for change in (dict(finding="Changed"), dict(version=True), dict(comparison="equal"),
                       dict(observation=self.record | dict(revision=2.0))):
            self.target.write_text(json.dumps(original | change), encoding="utf-8")
            self.invoke("--verify", self.target, reject=True)

    def test_shape_size_identity_and_range_limits(self):
        data = self.file.read_bytes()
        for change in (dict(version=True), dict(version=2), dict(revision=False), dict(revision=0),
                       dict(offset=True), dict(offset=-1), dict(offset=10), dict(size=len(data)+1),
                       dict(reference="0000"), dict(observed="ff"), dict(observed="FF00"),
                       dict(reference="00"*65), dict(sha256="0"*64), dict(id="../test"),
                       dict(schema="other"), dict(path="anything")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_observation(self.record | change, data)
        del self.record["revision"]
        with self.assertRaises(ValueError):
            check_observation(self.record, data)
        for raw in (b'{"id":"a","id":"b"}', b'{"n":NaN}', b"\xff", b"{}"*33000):
            with self.assertRaises(ValueError):
                read_document(raw)

    def test_failed_write_never_publishes_partial_output(self):
        with patch("insight.exchange.os.fsync", side_effect=OSError("full disk")):
            with self.assertRaises(OSError):
                save_new(self.target, self.record)
        self.assertEqual(list(self.folder.iterdir()), [self.source])

    def test_export_cannot_replace_a_hard_link_or_racing_writer(self):
        self.target.hardlink_to(self.source)
        original = self.source.read_bytes()
        with self.assertRaises(ValueError):
            save_new(self.target, self.record)
        self.assertEqual(self.source.read_bytes(), original)
        other = self.folder / "other.json"
        with patch("insight.exchange.os.fsync", side_effect=lambda fd: other.write_bytes(b"prior")):
            with self.assertRaises(FileExistsError):
                save_new(other, self.record)
        self.assertEqual(other.read_bytes(), b"prior")
