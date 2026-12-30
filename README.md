# Insight

Select an x64 instruction in a Windows program to see its bytes in the file. I use Insight to pin notes to those bytes so I can reopen a case at the same instruction.

## Testing only at the deadline would have missed the error

I isolated my game’s dash timer and set an eight-second deadline for the test. I gave Qwen3 8B the compiled instructions. At eight seconds, the model and the timer agreed I could dash. At 7.75 seconds, the timer still blocked the dash, but the model would have let me go early. It read the comparison backward in both builds.

[Trace the timer in your browser](https://seaboose.me/insight.html) · [Check the four saved answers](docs/decision-checks.md) · [Compare the three rules](examples/01-cooldown/Worked%20paper.md#blind-comparison-on-the-published-objects)

![Insight shows the encoded instruction at offset 0x1C beside its bytes and C++ source.](docs/insight-boundary.webp)

## Run Insight from the Windows source

With Python 3.12 or later and Tk on Windows x64, open `Insight-Windows/Launch Insight.pyw`. Choose **File → Explore example · plain**. The [timer exercise](examples/01-cooldown/Field%20guide.md) runs offline.

The source on `main` works without Surge. Only the [original handoff exercise](examples/02-surge-handoff/Field%20guide.md) needs the Surge receiver in [Insight 0.1.0-preview.1](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1).

<a name="a-correct-file-match-reached-the-game-too-late"></a>

[Setup](Insight-Windows/README.md) · [Verify a saved observation](docs/offline-exchange.md) · [100 scoring trials with Surge](cases/surge-detection/README.md#recheck-the-numbers) · [Design and tests](docs/standalone-review.md) · [Ghidra comparison](docs/owned-comparison.md) · [License](LICENSE) · [Sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
