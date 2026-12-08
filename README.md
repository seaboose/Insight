# Insight

Insight is a native Windows x64 workbench for read-only binary investigation. On Windows with Python 3.12 or later and Tk, open **Insight-Windows/Launch Insight.pyw**. The bundled cooldown example works with its retained listings. Opening an independent DLL requires the MSVC x64 build tools. See the [Windows setup instructions](Insight-Windows/README.md) for optional Ghidra decompilation.

| Start here | Then read |
| --- | --- |
| [1 · Inspect a cooldown boundary](examples/01-cooldown/Field%20guide.md) | [Worked paper and decision](examples/01-cooldown/Worked%20paper.md) |
| [2 · Take a Surge observation through Insight and back into a report](examples/02-surge-handoff/Field%20guide.md) | [Worked paper and decision](examples/02-surge-handoff/Worked%20paper.md) |

For the second guide, the included setup program installs the pinned Windows x64 Electron runtime from its official release and verifies the download. Both guides use recorded evidence. The optional Surge live collector is unsigned and may be blocked by Windows Application Control.

Use a new report and export folder for each run. Notes, revisions and findings are separate from the source binaries.

## Recognizing a known file before the score changes

Could I recognize a familiar file before a game awarded a point? I built a Windows tool to find patterns in files without running them. I called it **Insight**. I also built a game for repeatable tests, **Surge Movement Lab**, or **Surge** for short. Across two scripted rounds, Surge held the point in all 10 trials where I let a match from Insight reach it normally. Surge awarded all 20 points for the clean files. [Study and data](cases/surge-detection/README.md)

I ran both rounds on one computer with graphics off and used harmless files. The [Surge study note](https://github.com/seaboose/Surge/blob/main/docs/insight-score-study.md) explains how the game’s update rate affected the time it took to notice a file.

| Paper | What I cover |
| --- | --- |
| [Insight DLL Implementation Plan](cases/surge-detection/papers/Insight%20DLL%20Implementation%20Plan.docx) | Why I chose a Windows library for the handoff between Insight and Surge. |
| [Insight and Surge – Detection Drill](cases/surge-detection/papers/Insight%20and%20Surge%20-%20Detection%20Drill.docx) | How I set up a controlled scoring decision and checked what happened. |
| [Insight and Surge – Project Report](cases/surge-detection/papers/Insight%20and%20Surge%20-%20Project%20Report.docx) | What I measured during the rounds and what I can conclude from those results. |

## License

Insight is copyright Sebastian Marquez and available under the [MIT License](LICENSE). Bundled components retain their own licenses. See the [third-party notices](Surge/THIRD-PARTY-NOTICES.txt).
