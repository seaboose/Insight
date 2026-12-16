# Can a successful check still report a difference?

I built a Windows workbench called Insight to help me explain what a file shows. I wanted to know whether a successful check meant two values agreed. If I confused those outcomes, I could report a match that never happened.

## What did I change?

I used my [fictional counter](../examples/02-offline/README.md). The two bytes starting at file offset 8 spell **07**. I held the file and the observation metadata fixed and changed only the last digit of the saved reading in temporary copies. These were alternatives for one test, never two versions of a live record.

| Saved reading | Observed bytes in hex | Command exit code | Comparison |
| --- | --- | --- | --- |
| 07 | 30 37 | 0 | equal |
| 08 | 30 38 | 0 | different |

Both checks completed. I had to read the comparison to learn whether the bytes agreed. Neither result tells me why the reading changed or whether a device ever displayed it. I wrote the inputs myself.

From the repository root I can repeat this check in PowerShell.

```powershell
Set-Location Insight-Windows
python -E -B -m unittest discover -s tests -p test_exchange.py -k counter_single_variable -v
```

## What if I learn something after approval?

In **Analyst notes** I save the interpretation and review the cited instruction before approval. I export that revision under a fresh name. When new evidence arrives I choose **New note** and date the follow-up. I copy the original Finding ID and revision from the export along with the artifact SHA-256. The note number helps me find it locally. A reader with the earlier export can check the reference without access to my casebook. I enter that reference myself.

The desktop exports an approved note. The separate [offline command](offline-exchange.md) checks a producer’s saved observation. I keep their files separate because each answers a different question.

I used Codex to implement the changes and run the checks on Windows. Some tests simulated file choices. Others used real desktop controls and reopened a temporary casebook. A separate Codex reviewer checked the code, and Codex inspected the running windows at two sizes. I still want a first-time reader to try the exercise without help.
