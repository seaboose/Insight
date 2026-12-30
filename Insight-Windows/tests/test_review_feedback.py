"""Exercise desktop callbacks without a Tk window or a user profile."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from insight import dialogs
from insight.casebook import Casebook
from insight.findings import approve_revision, build_record, write_record
from insight.investigation import open_example
from insight.native import App
from insight.native_notes import Notes
from insight.pe import Image, Routine, Section


class ReviewFeedback(unittest.TestCase):
    def test_jump_clips_preview_and_preserves_selection(self):
        image = Image(b"ABCDtrailer", [Section(4096, 8, 0, 4, True)], 0, 4096)
        routine = Routine(4096, 4098, "entry", "fixture")
        app = SimpleNamespace(case=SimpleNamespace(image=image, routines=[routine]),
                              routine=routine, views=Mock(), status=Mock(), navigate=Mock())
        App.follow(app, 4099)
        text = app.views.flow_caption.configure.call_args.kwargs["text"]
        self.assertIn("offset 0x3", text)
        self.assertIn("raw bytes 44.", text)
        App.follow(app, 4100)
        self.assertIn("Ctrl+K", app.views.flow_caption.configure.call_args.kwargs["text"])
        app.navigate.assert_not_called()
        App.follow(app, 4096)
        app.navigate.assert_called_once_with(routine, 4096)

    def test_snapshot_and_listing_identity(self):
        case = SimpleNamespace(source="example", digest="ab"*32, data=None)
        with patch.object(dialogs, "inform") as show:
            for data, size in ((None, "unavailable"), (bytes(1234), "1,234 bytes")):
                case.data = data
                App.identity(SimpleNamespace(case=case, root=None))
                text = show.call_args.args[2]
                self.assertIn(case.digest, text)
                self.assertIn(size, text)

    def test_action_guidance(self):
        note = Mock(pinned=None, active=0)
        note.citation.return_value = ("ready", SimpleNamespace(rva=4, raw=b"\x90"))
        for approved, prediction, dirty, hint, enabled in (
            (False, True, False, "interpretation", (False, False, False, False)),
            (False, False, False, "Approval", (False, True, True, False)),
            (True, False, False, "Export", (False, True, False, True)),
            (True, False, True, "Save changes", (True, False, False, False)),
        ):
            note.history = [dict(approved=approved)]
            note.prediction = prediction
            note.dirty.return_value = dirty
            Notes.cursor_changed(note)
            self.assertIn(hint, note.guidance.configure.call_args.kwargs["text"])
            for button, active in zip((note.commit, note.review_button, note.approval, note.download), enabled):
                button.state.assert_called_with(["!disabled" if active else "disabled"])

    def test_reserved_names_before_replace(self):
        with (patch.object(dialogs, "input_value", side_effect=["a.request.json", "b.REVIEW.json", None]),
              patch.object(dialogs, "inform") as info, patch.object(dialogs, "confirm") as replace):
            self.assertIsNone(dialogs.choose_file(None, "note.md"))
            self.assertEqual(info.call_count, 2)
            replace.assert_not_called()

    def test_separate_follow_up_preserves_approved_export(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        store = Casebook(folder)
        self.addCleanup(store.db.close)
        case = open_example("plain")
        row = case.instructions(case.keys["ready"])[0]
        store.activate(case, "ready", row)
        pin = case.digest, "ready", row.rva, row.raw
        original = store.save_note(*pin, "Runtime check pending.")
        approve_revision(store, case, original, 1)
        before = build_record(store, case, original, 1)
        note = SimpleNamespace(case=case, store=store, active=0, history=store.revisions(original),
                               note={"id": original}, dirty=lambda: False, export_folder=None, notify=Mock())
        out = folder / "first.json"
        with patch.object(dialogs, "choose_file", side_effect=[out, None]) as choose:
            Notes.export(note)
            saved = out.read_bytes()
            Notes.export(note)
            self.assertEqual(choose.call_args.args[1].parent, folder)
        follow = store.save_note(*pin, f"2026-12-15 follow-up to note {original} r1. Synthetic check matched.")
        self.assertNotEqual(original, follow)
        self.assertFalse(store.revisions(follow)[0]["approved"])
        self.assertEqual(build_record(store, case, original, 1), before)
        self.assertEqual(out.read_bytes(), saved)
        store.save_note(*pin, "Later interpretation.", note=original, previous=1)
        approve_revision(store, case, original, 2)
        approve_revision(store, case, follow, 1)
        for candidate in (build_record(store, case, original, 2), build_record(store, case, follow, 1)):
            with self.assertRaises(FileExistsError):
                write_record(candidate, out, case)
            self.assertEqual(out.read_bytes(), saved)

    def test_existing_destination_never_offers_replacement(self):
        with TemporaryDirectory() as tmp:
            old = Path(tmp) / "prior.md"
            old.write_text("keep", encoding="utf-8")
            new = old.with_name("new.md")
            with (patch.object(dialogs, "input_value", side_effect=[str(old), str(new)]),
                  patch.object(dialogs, "inform") as info, patch.object(dialogs, "confirm") as replace):
                self.assertEqual(dialogs.choose_file(None, old), new)
                info.assert_called_once()
                replace.assert_not_called()
                self.assertEqual(old.read_bytes(), b"keep")
