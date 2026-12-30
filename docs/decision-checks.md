# Qwen3 reversed the cooldown comparison in both builds

All four saved Qwen3 8B answers scored 3/9 because the model chose `now <= deadline` where both compiled routines require `now >= deadline`. For the finite inputs I tested, the two expressions agree only at the deadline.

| Recorded timer answer | Decisions | Explanation | Request time |
| --- | ---: | ---: | ---: |
| Plain, initial | 3/9 | 1/2 | 1,059 ms |
| Plain, revision | 3/9 | 1/2 | 1,162 ms |
| Encoded, initial | 3/9 | 1/2 | 1,470 ms |
| Encoded, revision | 3/9 | 1/2 | 1,466 ms |

The revisions earned the same scores as the initial answers. With four replies from one model, I can’t isolate the effect of feedback or encoding.

## How the explanations earned one point out of two

After the run, I wrote a two-point rubric and scored the saved replies against the [worked listing](../examples/01-cooldown/Worked%20paper.md). The first point required identifying the instruction that writes the result and the comparison it uses. The second required explaining how the operand order determines that result.

| Build | What both replies identified | Error in both explanations |
| --- | --- | --- |
| Plain | `setbe` uses the flags from `comisd`. | The replies reversed the operands. The processor compares the deadline against the current time. |
| Encoded | `sete` uses the final comparison with `0xC3`. | The replies treated the conditional move as a comparison and included equality. The move happens only when the deadline is strictly above the current time. |

The evaluator prints these judgments and reasons only for the four sealed replies. New explanations need their own review.

## Reproduce the timer comparison offline

From the repository root, run these commands in PowerShell with Python 3.12 or later.

```powershell
Set-Location Insight-Windows
$timer = python -E -B -m insight.timer_compare --controls | ConvertFrom-Json
$timer.inputs
$timer.baseline.builds.plain.stages
$timer.baseline.builds.encoded.stages
$timer.offline_evaluation
python -E -B -m unittest discover -s tests -p "test_*compare.py" -v
```

For each deadline (1, 8 and 64 seconds), I tested the quarter second before and after it as well as the deadline itself. In time order, the expected decisions are false, true and true. The report numbers rows from zero. Each revision received only its own initial answer and the public feedback alongside its packet.

With Qwen3 8B Q4_K_M already loaded in Ollama 0.40.14, the four requests took 5.157 seconds in total. I didn’t measure peak memory during inference. The [manifest](../Insight-Windows/cases/survive-cooldown/blind/manifest.json) identifies the compiled objects and instruction ranges, while the [event receipts](../Insight-Windows/cases/survive-cooldown/blind/events) identify the model weights.

The offline evaluator times its own work separately and excludes Python startup and printing. When it reports memory use, the figure covers the entire evaluator process.

## Check another archive without changing the baseline

Append `--archive PATH` to the timer command for a complete sealed `insight-blind/1` folder with its `events` directory. The evaluator checks both stages of both builds. It requires distinct requests and different model fingerprints, with settings matching apart from the model name. The hashes can expose an inconsistency, but they cannot prove who made the records or whether the runs were independent.

A wrong answer in the required format keeps its score, while timeouts and abstentions receive none. A malformed answer stays invalid. To inspect one separately, preserve the original and run `python -E -B -m insight.timer_compare --check-reply plain answer.json`. This inspection cannot create a verified run.

The [earlier interrupted attempt](../examples/01-cooldown/Worked%20paper.md#blind-comparison-on-the-published-objects) remains outside the four sealed answers. Damage to a sealed record stops verification.

## A signed comparison admits batches below the minimum

The [batch size check](../examples/03-batch/batch.cpp) accepts counts from 2 through 5. The compiler subtracts two and tests whether the unsigned 32-bit result is at most three. For a count of one, the subtraction wraps to 4,294,967,295. Reading that value as signed gives −1 and lets the undersized batch through.

| Synthetic control | Decisions | Explanation |
| --- | ---: | ---: |
| Signed comparison | 6/9 | 1/2 |
| Unsigned comparison | 9/9 | 2/2 |

The synthetic controls disagree on 0, 1 and 4,294,967,295. The explanation score assigns one point to the adjustment and one to the comparison condition. Those two fields tell me nothing about the rest of an explanation.

I used Microsoft’s x64 C++ tools 14.44.35207. To repeat the check, open Developer PowerShell for x64 at the repository root.

```powershell
$obj = Join-Path $env:TEMP ("batch-" + [guid]::NewGuid().ToString() + ".obj")
cl /nologo /c /O2 "/Fo$obj" examples/03-batch/batch.cpp
dumpbin /nologo /disasm $obj
Set-Location Insight-Windows
python -E -B -m insight.batch_compare --packet
python -E -B -m insight.batch_compare --controls
```

Give the reader just the packet. Save their replies separately and run `python -E -B -m insight.batch_compare --initial first.json --revision second.json`. The report hashes each file, including malformed replies, and leaves both untouched. A valid revision cannot erase an invalid first attempt.

I still need a model reply for the batch exercise and a second, independently collected timer run.

Codex helped me review the replies and implement the tests. I used it to run them, compile the batch example and check all four instructions.
