# Insight

Insight is a Windows workbench for studying compiled software. It connects instructions and file bytes to a reviewer’s notes so another person can check how a conclusion was reached.

I built Insight to learn how my code changes when I compile it. In the first exercise, I compare two builds of a cooldown timer. Does the timer report that the player is ready at exactly eight seconds, or only after that?

**[Trace the cooldown rule in your browser](https://seaboose.me/insight.html)**

![Insight highlights the instruction at offset 0x1C in the encoded build, with the matching bytes below and the C++ return statement alongside.](docs/insight-boundary.webp)

Insight works independently of Surge. It can also [check a saved observation](docs/offline-exchange.md) against a reference file without running that file.

## Getting started

Use Python 3.12 or later with Tk on Windows x64. Open `Insight-Windows/Launch Insight.pyw` and choose **File → Explore example · plain**. The [first exercise](examples/01-cooldown/Field%20guide.md) uses saved listings and runs offline.

These steps use the standalone source on `main`. The [0.1.0-preview.1 download](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1) includes a special Surge build for the [original handoff exercise](examples/02-surge-handoff/Field%20guide.md).

[Setup](Insight-Windows/README.md) · [Design and tests](docs/standalone-review.md) · [Ghidra comparison](docs/owned-comparison.md) · [License](LICENSE) · [Sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
