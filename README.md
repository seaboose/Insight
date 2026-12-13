# Insight

I built a Windows workbench for reading compiled code and called it **Insight**. I use it to check what the bytes support before I write a finding.

## Does a cooldown end exactly on time?

I start with two builds of the same small example. On Windows x64 with Python 3.12 or later and Tk, I open **Insight-Windows/Launch Insight.pyw** and choose **File → Explore example · plain**. The saved listings let me compare the two builds offline. [Field guide](examples/01-cooldown/Field%20guide.md) · [Worked paper](examples/01-cooldown/Worked%20paper.md)

For a quick check from the repository root I use PowerShell.

```powershell
Set-Location Insight-Windows
python -B -m insight replay
python -B -m insight.blind verify cases/survive-cooldown/blind --events cases/survive-cooldown/blind/events
```

The replay scores saved submissions. The second command also verifies the four original responses against the sealed pair. [Windows setup and optional DLL tools](Insight-Windows/README.md)

## Can another tool send me an observation?

I made a small counter example so I could try the exchange with a text file. A saved reading says 08. The reference file says 07. I can check the exact two bytes and save my interpretation for a second reader. The same command accepts an older lab capture through a compatibility option. [Try the offline exercise](examples/02-offline/README.md) · [Version 1 format](docs/offline-exchange.md)

I used Codex to implement and run the automated checks for this change. The Windows job exercises the desktop with a temporary profile and checks the saved evidence. A first-time reader still needs to try the instructions independently. [Scope and review notes](docs/standalone-review.md)

## Where is the earlier work?

I made a separate application for recording evidence called **Surge**. The old second tutorial used its special 0.4.5-acceptance.1 receiver. I kept the [recorded example and reproduction instructions](examples/02-surge-handoff/Field%20guide.md) with the release information. The [historical scoring study](cases/surge-detection/README.md) includes its measurements and offline checker.

## License

Copyright 2026 Sebastian Marquez. [MIT license](LICENSE) · [Retained sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
