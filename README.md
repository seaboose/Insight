# Insight

I gave my test timer an eight-second deadline. Qwen3 8B and the timer agreed that I could dash at eight seconds, but at 7.75 seconds the model would have let me dash early. That second test showed that Qwen3 had read the comparison backward in both builds.

I use Insight on Windows to see how the compiler translated my C++ into x64 instructions. Selecting an instruction shows its file bytes, so I can pin a note to them and return to the same instruction when I reopen the case.

[Trace the cooldown rule in your browser](https://seaboose.me/insight.html)

![Insight highlights the instruction at offset 0x1C in the encoded build, with the matching bytes below and the C++ return statement alongside.](docs/insight-boundary.webp)

## Testing only at the deadline would have missed the error

Each of the four saved answers scored 3/9 because the reversed rule agrees with the compiled timer only at equality. Encoding changed the instructions, but the scores stayed the same. With one model and two builds, I can’t isolate the effect of encoding.

[Check the four answers](examples/01-cooldown/Worked%20paper.md#blind-comparison-on-the-published-objects) · [Replay the decisions and review the explanations](docs/decision-checks.md)

The [batch size exercise](examples/03-batch/batch.cpp) tests a different mistake. A signed comparison admits a batch of one when the minimum is two. I’ve checked only synthetic answers so far and have no model result for that exercise.

## A correct file match reached the game too late

Surge awarded the point in all 20 trials where I delayed a correct match. In one trial, Insight found the match after about 70 ms, but the result reached Surge at 268 ms, past the 250 ms deadline. I used harmless files and an earlier game build.

[Explore the 100 trials](https://seaboose.me/#timing) · [Check the measurements](cases/surge-detection/README.md#recheck-the-numbers)

## Run Insight from the Windows source

Use Python 3.12 or later with Tk on Windows x64. Open `Insight-Windows/Launch Insight.pyw` and choose **File → Explore example · plain**. The [first exercise](examples/01-cooldown/Field%20guide.md) uses saved listings and runs offline.

The source on `main` runs without Surge. To [check a saved observation](docs/offline-exchange.md), supply the reference file and the reading. Insight reads the file without running it. Only the [original handoff exercise](examples/02-surge-handoff/Field%20guide.md) needs the special Surge build in the [0.1.0-preview.1 download](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1).

[Setup](Insight-Windows/README.md) · [Design and tests](docs/standalone-review.md) · [Ghidra comparison](docs/owned-comparison.md) · [License](LICENSE) · [Sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
