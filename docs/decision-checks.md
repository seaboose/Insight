# Did the model explain its decision correctly?

**Qwen3 8B scored 3/9 on every saved timer answer.** I built a Windows workbench called Insight to study what happens to code I write when a compiler translates it. I wanted to know whether a model could explain a decision even when it predicted the wrong result.

My timer becomes ready at the deadline. Both builds use the same rule. The model predicted `now <= deadline` each time. That gives the right answer at the deadline and the wrong answer on either side. Changing the build and giving feedback produced no score difference in this small run. I cannot conclude that encoding helped or hurt.

| Recorded timer answer | Decisions | Explanation | Request time |
| --- | ---: | ---: | ---: |
| Plain, initial | 3/9 | 1/2 | 1,059 ms |
| Plain, revision | 3/9 | 1/2 | 1,162 ms |
| Encoded, initial | 3/9 | 1/2 | 1,470 ms |
| Encoded, revision | 3/9 | 1/2 | 1,466 ms |

## How did I check the explanation?

I used Codex to review the four archived explanations against the [worked listing](../examples/01-cooldown/Worked%20paper.md). I added this rubric after the run. It gives one point for identifying the instruction that writes the final result and the comparison it depends on. The second point requires explaining the order of the operands and how that order determines the answer.

In both plain replies the model connected `setbe` to `comisd`. Its prose reversed the operands. The processor compares the deadline against the current time. In both encoded replies it linked `sete` to the final check against 0xC3. It incorrectly described the conditional move as the comparison and included equality in the move condition. The move happens only when the deadline is strictly above the current time.

These are retrospective judgments on the exact sealed replies. The command reports those annotations only for the pinned baseline. It prints the reasons so a reader can challenge the scores. It leaves new prose for separate review.

## How do I reproduce the result?

From the repository root I use Python 3.12 or later in PowerShell. These commands work offline.

```powershell
Set-Location Insight-Windows
$timer = python -E -B -m insight.timer_compare --controls | ConvertFrom-Json
$timer.inputs
$timer.baseline.builds.plain.stages
$timer.baseline.builds.encoded.stages
$timer.offline_evaluation
python -E -B -m unittest discover -s tests -p "test_*compare.py" -v
```

I check a quarter second before and after each deadline, plus the exact deadline. For each of 1, 8 and 64 seconds the expected decisions in time order are false, true and true. The report numbers rows from zero. The initial answer and its revision have distinct request hashes. The revision received its own initial answer and public feedback.

The [input manifest](../Insight-Windows/cases/survive-cooldown/blind/manifest.json) identifies the two compiled objects and their instruction ranges. The [event receipts](../Insight-Windows/cases/survive-cooldown/blind/events) identify the model weights. The local runner used Ollama 0.40.14 and Qwen3 8B Q4_K_M. The four requests took 5.157 seconds in total with the model already loaded. Peak inference memory was unrecorded. The command measures the offline check separately. Its clock excludes Python startup and printing. Its peak memory figure covers the whole evaluator process where available.

For another local run I can append `--archive PATH` to the timer command. I need a complete sealed `insight-blind/1` folder with its events directory. The evaluator checks both builds and both stages. It requires different model fingerprints, distinct requests and matching settings apart from the model name. Hashes check consistency. They cannot establish who created the records or prove independence.

A valid wrong answer keeps its score. Timeouts and abstentions are unscored. A malformed answer remains invalid. I preserve the original file and inspect it separately with `python -E -B -m insight.timer_compare --check-reply plain answer.json`. That cannot create a verified run. The [earlier interrupted attempt](../examples/01-cooldown/Worked%20paper.md#blind-comparison-on-the-published-objects) stays outside the four sealed answers. Damage to a sealed record stops verification.

## Does the same method work on a second example?

I wrote a [batch size check](../examples/03-batch/batch.cpp) for a classroom machine. I used Codex to compile the source with Microsoft’s x64 C++ tools 14.44.35207 and check the four instructions. To repeat that step I use an x64 Developer PowerShell from the repository root.

```powershell
$obj = Join-Path $env:TEMP ("batch-" + [guid]::NewGuid().ToString() + ".obj")
cl /nologo /c /O2 "/Fo$obj" examples/03-batch/batch.cpp
dumpbin /nologo /disasm $obj
Set-Location Insight-Windows
python -E -B -m insight.batch_compare --packet
python -E -B -m insight.batch_compare --controls
```

Only counts from 2 through 5 fit. The compiler subtracts two and checks whether the result is at most three as an unsigned 32-bit number. For a count of one, subtracting two wraps to 4,294,967,295. Treating that as a signed number gives −1 and admits a batch that is too small.

| Synthetic control | Decisions | Explanation |
| --- | ---: | ---: |
| Signed comparison | 6/9 | 1/2 |
| Unsigned comparison | 9/9 | 2/2 |

The controls disagree on 0, 1 and 4,294,967,295. Here I score the adjustment and comparison condition separately, one point each. These structured fields test two specific claims. They cannot measure the quality of a full explanation.

I can give a reader just the packet and save their JSON replies in separate files. I use `python -E -B -m insight.batch_compare --initial first.json --revision second.json` to score them. The report keeps a hash for each reply, including malformed ones. It leaves both files untouched. A valid revision cannot erase an invalid first attempt.

I used Codex to implement and run these checks. The batch results are synthetic. A second independently collected model run and a model answer to the batch exercise are still open.
