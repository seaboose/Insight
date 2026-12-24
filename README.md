# Insight

Qwen3 8B read my cooldown comparison backward in both builds. At the eight-second deadline, its answer still let me dash. At 7.75 seconds, the model would have let me dash early.

I use Insight on Windows to check how the compiler translated my C++ into x64 instructions. Selecting an instruction shows the corresponding file bytes. I can pin a note to those bytes and come back to the same instruction after reopening the case.

[Trace the cooldown rule in your browser](https://seaboose.me/insight.html)

![Insight highlights the instruction at offset 0x1C in the encoded build, with the matching bytes below and the C++ return statement alongside.](docs/insight-boundary.webp)

## Why the model scored 3/9 on the cooldown

All four saved answers passed the three equality tests and failed every case on either side. Encoding the timer changed the instructions, but the scores stayed the same. One model and two builds leave the effect of encoding open.

[Check the four answers](examples/01-cooldown/Worked%20paper.md#blind-comparison-on-the-published-objects) · [Replay the decisions and review the explanations](docs/decision-checks.md)

The [batch size exercise](examples/03-batch/batch.cpp) isolates a different mistake. A signed comparison admits a batch of one when the minimum is two. I’ve checked synthetic answers only. I have no model result for that exercise.

## Why a matching file still earned a point

Surge awarded the point in all 20 trials where I delayed delivery of a correct match. In one trial, Insight found the match after about 70 ms. By the time the result reached the game at 268 ms, the 250 ms deadline had passed. These trials used an earlier game build and harmless files.

[Explore the 100 trials](https://seaboose.me/#timing) · [Check the measurements](cases/surge-detection/README.md#recheck-the-numbers)

## Run Insight from the Windows source

Use Python 3.12 or later with Tk on Windows x64. Open `Insight-Windows/Launch Insight.pyw` and choose **File → Explore example · plain**. The [first exercise](examples/01-cooldown/Field%20guide.md) uses saved listings and runs offline.

The source on `main` runs without Surge. To [check a saved observation](docs/offline-exchange.md), supply the reference file and the reading. Insight reads the file without running it. Only the [original handoff exercise](examples/02-surge-handoff/Field%20guide.md) needs the special Surge build in the [0.1.0-preview.1 download](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1).

[Setup](Insight-Windows/README.md) · [Design and tests](docs/standalone-review.md) · [Ghidra comparison](docs/owned-comparison.md) · [License](LICENSE) · [Sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
