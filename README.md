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

## Where is the earlier work?

I made a separate application for recording evidence called **Surge**. The old second tutorial used its special 0.4.5-acceptance.1 receiver. I kept the [recorded example and reproduction instructions](examples/02-surge-handoff/Field%20guide.md) with the release information. The [historical scoring study](cases/surge-detection/README.md) includes its measurements and offline checker.

## License

Copyright 2026 Sebastian Marquez. [MIT license](LICENSE) · [Retained sample attribution](examples/02-surge-handoff/Surge-MIT.txt)
