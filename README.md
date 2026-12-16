# Insight

At exactly eight seconds, my cooldown rule and the version Qwen3 read from the compiled code both let me dash. A quarter of a second earlier, we disagree.

I’m learning reverse engineering by looking for my own C++ logic in the compiled program. Insight is the Windows tool I use to compare instructions with the bytes in the file and save notes on what I think they do. The first exercise uses two builds of the same timer.

**[Trace the cooldown rule in your browser](https://seaboose.me/insight.html)**

![Insight highlights the instruction at offset 0x1C in the encoded build, with the matching bytes below and the C++ return statement alongside.](docs/insight-boundary.webp)

If you want to try the timer yourself, make a prediction before opening the [results of the model comparison](examples/01-cooldown/Worked%20paper.md#blind-comparison-on-the-published-objects).

I checked the four saved Qwen3 8B answers. Each scored **3/9**. Only the ties were right. The two builds had identical scores, so this experiment gives me no evidence that encoding changed the result. [Replay the decisions and check the explanations](docs/decision-checks.md).

I also wrote a [second exercise about batch sizes](examples/03-batch/batch.cpp). It has synthetic controls and no recorded model result yet.

Insight works independently of Surge. It can also [check a saved observation](docs/offline-exchange.md) against a reference file without running that file.

## Can a correct match arrive too late?

I had Insight scan harmless files while an earlier build of my game waited to award a point. In one trial, Insight found the match about 70 ms in, well within the game’s 250 ms deadline. I deliberately delayed delivery. By the time the game got the result at 268 ms, the player already had the point.

[Explore all 100 trials across five conditions](https://seaboose.me/#timing) · [Check the measurements](cases/surge-detection/README.md#recheck-the-numbers)

## Getting started

Use Python 3.12 or later with Tk on Windows x64. Open `Insight-Windows/Launch Insight.pyw` and choose **File → Explore example · plain**. The [first exercise](examples/01-cooldown/Field%20guide.md) uses saved listings and runs offline.

These steps use the standalone source on `main`. The [0.1.0-preview.1 download](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1) includes a special Surge build for the [original handoff exercise](examples/02-surge-handoff/Field%20guide.md).

[Setup](Insight-Windows/README.md) · [Design and tests](docs/standalone-review.md) · [Ghidra comparison](docs/owned-comparison.md) · [License](LICENSE) · [Sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
