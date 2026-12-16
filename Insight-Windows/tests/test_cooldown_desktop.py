"""Walk the first tutorial in the native workbench with a disposable casebook."""

from pathlib import Path
from tempfile import TemporaryDirectory
import time
import tkinter as tk
import unittest
from unittest.mock import patch

from insight.native import App, prepare_window


class CooldownDesktop(unittest.TestCase):
    def test_examples_and_sealed_pair(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        root = tk.Tk()
        root.attributes("-alpha", 0)
        prepare_window(root)
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("Unexpected process")))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("Unexpected network")))
        errors = []
        root.report_callback_exception = lambda _, error, trace: errors.append(str(error))
        app = App(root, folder)
        self.addCleanup(app.pool.shutdown, wait=True)
        self.addCleanup(app.close)
        app.error = errors.append

        def settle():
            deadline = time.monotonic() + 15
            while True:
                root.update()
                self.assertFalse(errors, errors)
                if app.pending is None:
                    return
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.01)

        settle()
        bar = root.nametowidget(root.cget("menu"))
        files = root.nametowidget(bar.entrycget("File", "menu"))
        for build, offset, op in (("plain", 4, "setbe"), ("encoded", 28, "sete")):
            files.invoke("Explore example · " + build)
            settle()
            self.assertEqual(app.case.example["name"], build)
            if build == "plain":
                app.navigate(app.case.keys["main"], 0x5d)
                settle()
                self.assertEqual(app.citation()[1].raw, bytes.fromhex("e8 00 00 00 00"))
            app.navigate(app.case.keys["ready"], offset)
            settle()
            self.assertEqual(app.citation()[1].op, op)
        app.open_trials()
        settle()
        app.blind_window.reveal()
        settle()
        self.assertEqual(app.blind_window.report["pair_seal_sha256"],
                         "b712d5b7d09bcd24fd2b51c4030d703dc46271f5c93253eea7b4ba792b8bd5c5")
