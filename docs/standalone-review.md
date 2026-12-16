# Why does Insight run on its own?

The original tutorial required a special Surge build. A reader with the public release could follow each step and still be missing the menu it described. I removed the bundled copy and kept the [original exercise](../examples/02-surge-handoff/Field%20guide.md) for anyone reproducing that work.

## What changed?

At [f630f43](https://github.com/seaboose/Insight/tree/f630f43052af1b56f012ef3dacd5efec23e8c23c), 84 of 192 paths belonged to Surge. Forty of those files had identical Git blob IDs in [Surge](https://github.com/seaboose/Surge/tree/d308ead2e1a7b84456bb5354fa23617f27fb541c). Shipping both copies made it hard to tell which version a test covered.

The [standard exchange](../Insight-Windows/insight/exchange.py) reads a reference and a saved observation. The [legacy adapter](../Insight-Windows/insight/surge_exchange.py) handles older captures. It uses the same verified byte range for the offset and the comparison. All seven saved previews matched the previous implementation.

## What did I verify locally?

I used Codex to run 22 tests on Windows with Python 3.12. The [exchange tests](../Insight-Windows/tests/test_exchange.py) check that standard input works without the collector adapter. They also cover duplicate records and interrupted writes.

In the encoded cooldown exercise, the strict comparison `>` scored 6/9 because it failed all three equality cases. Changing the saved answer to `>=` gave 9/9. The [four original model submissions](../examples/01-cooldown/Worked%20paper.md) each used `<=` and scored 3/9. Replaying those submissions checks the saved evidence without calling a model.

```powershell
Set-Location Insight-Windows
python -E -B -m unittest discover -s tests -v
```

## What remains open?

The file comparison cannot authenticate the producer or establish which reading is current. My next check is whether a first-time reviewer can distinguish an approved note from a later observation without help.
