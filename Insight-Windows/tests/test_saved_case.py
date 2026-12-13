"""Exercise the retained casebook and evidence without loading the lab DLL."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from insight.casebook import Casebook
from insight.investigation import open_dll, open_example
from insight.pe import Instruction
from insight.surge_exchange import attach_observation, read_observations, read_saved_observation


class SavedCase(unittest.TestCase):
    def test_replay_and_desktop_listings(self):
        for name, expected in (("plain", {4: "setbe"}), ("encoded", {14: "cmova", 26: "cmp", 28: "sete"})):
            case = open_example(name)
            rows = case.instructions(case.keys["ready"])
            self.assertEqual({r.rva: r.op for r in rows if r.rva in expected}, expected)
            self.assertEqual(rows[-1].op, "ret")

    def test_stale_revision_wrong_identity_and_existing_citation_preserve_notes(self):
        folder = Path(__file__).resolve().parents[2] / "examples" / "02-surge-handoff"
        case = open_dll(folder / "lab_module_v2.dll")
        observations = read_observations(folder / "observation.jsonl")
        first = observations[0]
        self.assertEqual(len(observations), 6)
        row = Instruction(0x1010, bytes.fromhex("8bc1"), "mov", "eax,ecx", None, "next")
        store = Casebook(Path(self.enterContext(TemporaryDirectory())))
        self.addCleanup(store.db.close)
        key = "1010"
        store.activate(case, key, row)
        args = case.digest, key, row.rva, row.raw
        note = store.save_note(*args, "First.")
        store.save_note(*args, "Second.", note=note, previous=1)
        for revision, record in ((1, first), (3, first), (2, first | {"module_sha256": "0"*64}),
                                 (2, first | {"reference_hex": "00"*9})):
            with self.assertRaises(ValueError):
                attach_observation(store, case, note, revision, record)
        self.assertIsNone(read_saved_observation(store, case.digest, note, 2))
        attach_observation(store, case, note, 2, first)
        with self.assertRaises(ValueError):
            attach_observation(store, case, note, 2, first | {"phase": "another"})
        self.assertEqual(read_saved_observation(store, case.digest, note, 2), first)
        self.assertEqual([r["body"] for r in store.revisions(note)], ["First.", "Second."])
        self.assertEqual(store.note_pin(case.digest), (note, 2))
