# Insight now reads saved observations without installing Surge

The original tutorial required a menu missing from the public Surge release. I removed the bundled Surge copy from Insight and kept the [original exercise](../examples/02-surge-handoff/Field%20guide.md) available for readers who need the old receiver.

## A standard reader and a separate adapter for older captures

The copy bundled at [f630f43](https://github.com/seaboose/Insight/tree/f630f43052af1b56f012ef3dacd5efec23e8c23c) shared forty identical files with [Surge](https://github.com/seaboose/Surge/tree/d308ead2e1a7b84456bb5354fa23617f27fb541c). Even with matching Git blob IDs for those files, I couldn’t tell at a glance which version a test covered.

The [standard exchange](../Insight-Windows/insight/exchange.py) reads a reference and a saved observation. The [legacy adapter](../Insight-Windows/insight/surge_exchange.py) handles older captures. It uses the same verified byte range for the offset and the comparison. All seven saved previews matched the previous implementation.

## Windows checks and cooldown results

I used Codex to run the [exchange tests](../Insight-Windows/tests/test_exchange.py) on Windows with Python 3.12 during the standalone review. They cover duplicate records, interrupted writes and whether the standard reader still works without the collector adapter.

| Answer for the encoded timer | Decisions | Where it failed |
| --- | ---: | --- |
| Strict comparison `now > deadline` | 6/9 | Every equality case |
| Corrected comparison `now >= deadline` | 9/9 | No failures on these inputs |
| Recorded model comparison `now <= deadline` | 3/9 | Every unequal case |

The [four original model answers](../examples/01-cooldown/Worked%20paper.md) used the last comparison across both builds. The replay reads the saved answers offline. Run the current tests from the repository root.

```powershell
Set-Location Insight-Windows
python -E -B -m unittest discover -s tests -v
```

## Limits of the file comparison

The reader needs a trusted current observation. Matching bytes alone establish neither who supplied it nor which revision is current. I haven’t checked whether a first-time reviewer can distinguish an approved note from a later observation without help.
