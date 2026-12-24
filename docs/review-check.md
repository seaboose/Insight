# Exit code 0 can accompany a byte mismatch

Insight returned exit code 0 for both readings of my [fictional counter](../examples/02-offline/README.md). The exit code tells me the check finished. I have to read `comparison` to tell whether the bytes matched.

## Changing the last digit of the saved reading

The two bytes starting at file offset 8 spell **07**. I wrote two test inputs by hand, changing only the last digit of the reading in a temporary copy. Both inputs used the same reference file and metadata.

| Saved reading | Observed bytes in hex | Command exit code | Comparison |
| --- | --- | --- | --- |
| 07 | 30 37 | 0 | equal |
| 08 | 30 38 | 0 | different |

Neither test establishes what a device displayed. To reproduce the comparison, run this command from the repository root in PowerShell.

```powershell
Set-Location Insight-Windows
python -E -B -m unittest discover -s tests -p test_exchange.py -k counter_single_variable -v
```

## Record new evidence after approving a note

In **Analyst notes**, I check the cited instruction before approving a revision and export it under a fresh name. If new evidence changes my reading, I choose **New note** and date the follow-up. I enter the original Finding ID and revision by hand, along with the artifact’s SHA-256. Someone with the old export can then check my reference without access to my casebook.

I keep the desktop export separate from the [offline comparison](offline-exchange.md). The export records what I approved. The command checks a producer’s observation against the supplied file.

I used Codex to implement the changes and run the Windows checks. The tests included simulated file choices and actual desktop controls with a temporary casebook reopened for review. A separate Codex reviewer checked the code. Codex also inspected the windows at two sizes. I haven’t tested whether a first-time reader can follow the references unaided.
