# Insight

Insight is a Windows workbench for studying compiled software. It connects instructions and file bytes to a reviewer’s notes so another person can check how a conclusion was reached.

I built Insight to learn how code I write changes when it is compiled. I wanted to compare my interpretation with tools such as Ghidra and understand which details a higher-level explanation can leave out.

Insight works independently of Surge. It can also [check a saved observation](docs/offline-exchange.md) against a reference file without running that file.

## Getting started

Use Python 3.12 or later with Tk on Windows x64. Open `Insight-Windows/Launch Insight.pyw` and choose **File → Explore example · plain**. The [first exercise](examples/01-cooldown/Field%20guide.md) uses saved listings and runs offline.

These steps use the standalone source on `main`. The [0.1.0-preview.1 download](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1) includes a special Surge build for the [original handoff exercise](examples/02-surge-handoff/Field%20guide.md).

[Setup](Insight-Windows/README.md) · [Design and tests](docs/standalone-review.md) · [Ghidra comparison](docs/owned-comparison.md) · [License](LICENSE) · [Sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
