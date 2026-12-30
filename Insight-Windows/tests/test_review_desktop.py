"""Check real Tk review controls and reopen the same temporary casebook."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import patch

from insight import dialogs
from insight.native import App, prepare_window
from insight.findings import packaged_object


def children(widget):
    for child in widget.winfo_children():
        yield child
        yield from children(child)


class ReviewDesktop(unittest.TestCase):
    def test_shutdown_with_modal_open(self):
        root = tk.Tk()
        root.attributes("-alpha", 0)
        prepare_window(root)
        root.update()
        root.focus_force()
        prompt = dialogs.Prompt(root, "Shutdown check")
        root.after(150, root.destroy)
        self.assertIsNone(prompt.show(prompt.finish, "Close", cancel=None))

    def start(self):
        root = self.root = tk.Tk()
        root.attributes("-alpha", 0)
        prepare_window(root)
        self.app = App(root, self.folder)
        self.errors = []
        root.report_callback_exception = lambda _, error, trace: self.errors.append(error)
        self.app.error = self.errors.append
        self.settle()
        return self.app.notes

    def settle(self):
        deadline = time.monotonic() + 12
        while True:
            self.root.update()
            self.assertFalse(self.errors, self.errors)
            if self.app.pending is None:
                break
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)

    def stop(self):
        self.app.pool.shutdown(wait=True)
        with patch.object(self.app.notes, "allow_discard", return_value=True):
            self.app.close()

    def modal(self, check):
        failures = []
        self.assertFalse(self.app.notes.review_button.instate(["disabled"]))
        inspected = []
        def inspect():
            dialog = next(w for w in self.root.winfo_children() if isinstance(w, dialogs.Prompt))
            try:
                inspected.append(dialog)
                book = next(w for w in children(dialog) if isinstance(w, ttk.Notebook))
                buttons = {w.cget("text"): w for w in dialog.actions.winfo_children()}
                check(book, buttons)
            except Exception as error:
                failures.append(error)
            finally:
                if dialog.winfo_exists():
                    dialog.finish()
        self.root.after(100, inspect)
        self.app.notes.review_button.invoke()
        self.settle()
        self.assertEqual(len(inspected), 1)
        if failures:
            raise failures[0]

    def test_review_keyboard_history_and_reopen(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.addCleanup(self.stop)
        notes = self.start()
        app = self.app
        with patch.object(dialogs, "inform") as info:
            app.identity()
            self.assertIn(f"{len(packaged_object(app.case)):,} bytes", info.call_args.args[2])
        start = app.citation()
        app.follow("ready")
        self.settle()
        self.assertEqual(app.citation()[0], "ready")
        app.visit(-1)
        self.settle()
        self.assertEqual(app.citation(), start)
        for i, body in enumerate(("Prediction.", "Draft.", "Runtime check pending.")):
            notes.editor.delete("1.0", "end")
            notes.editor.insert("1.0", body)
            self.settle()
            notes.save(prediction=i == 0)
        notes.set_revision(0)
        self.assertIn("later revision", notes.guidance.cget("text"))
        self.assertTrue(notes.review_button.instate(["disabled"]))
        notes.set_revision(1)

        def historical(book, buttons):
            self.assertEqual(set(buttons), {"Close"})
            for entry in children(book):
                if isinstance(entry, tk.Text):
                    self.assertEqual(str(entry.cget("state")), "disabled")
        self.modal(historical)
        notes.set_revision(2)

        def keyboard(book, buttons):
            book.focus_force()
            book.event_generate("<Return>")
            self.assertTrue(book.winfo_exists())
            book.select(2)
            book.update_idletasks()
            entry = next(w for w in children(book.nametowidget(book.tabs()[2])) if isinstance(w, tk.Text))
            entry.focus_force()
            entry.insert("1.0", "One")
            entry.event_generate("<Return>")
            self.assertEqual(entry.get("1.0", "end-1c"), "One\n")
            entry.event_generate("<Escape>")
            self.assertFalse(book.winfo_exists())
        self.modal(keyboard)
        self.assertFalse(notes.history[-1]["approved"])
        self.modal(lambda book, buttons: buttons["Approve revision"].invoke())
        self.assertTrue(notes.history[-1]["approved"])
        out = self.folder / "approved.json"
        with patch.object(dialogs, "choose_file", return_value=out):
            notes.download.invoke()
        original = out.read_bytes()
        finding = json.loads(original)
        notes.new()
        notes.editor.insert("1.0", f"2026-12-15 follow-up to {finding['finding_id']} revision 3.")
        self.settle()
        notes.commit.invoke()
        notes.approval.invoke()
        follow = self.folder / "later.md"
        with patch.object(dialogs, "choose_file", return_value=follow):
            notes.download.invoke()
        self.stop()
        notes = self.start()
        self.assertIn(finding["finding_id"], notes.baseline)
        notes.load(next(i for i, item in enumerate(notes.saved) if item["id"] != notes.note["id"]))
        self.assertEqual(notes.baseline, "Runtime check pending.")
        self.assertEqual(notes.history[-1]["approved"], finding["revision"]["approved"])
        self.assertEqual(out.read_bytes(), original)
        self.assertIn(finding["finding_id"], follow.read_text(encoding="utf-8"))
