# Insight

I started with a question about cooldowns. If I try an ability at the exact instant its timer ends, should it work? I wanted to see where the answer ended up in the compiled program.

## Where would I look first?

[Try the cooldown example](examples/01-cooldown/Field%20guide.md) with the saved listings. Write down your prediction for the boundary before opening the [worked example](examples/01-cooldown/Worked%20paper.md). I found it helpful to look at the same decision in two builds.

On Windows x64 with Python 3.12 or later and Tk, open **Insight-Windows/Launch Insight.pyw**. The saved example runs independently. To inspect a separate DLL, see the [Windows setup guide](Insight-Windows/README.md) for the MSVC x64 build tools and optional Ghidra support.

## Why can't I find the second exercise in my copy of Surge?

I used a **special Surge 0.4.5-acceptance.1 receiver** for this experiment. The [Insight preview](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1) includes it in the Surge folder. The regular Surge download lacks the two commands this exercise uses.

[Follow an observation into a report](examples/02-surge-handoff/Field%20guide.md) · [Compare with my notes](examples/02-surge-handoff/Worked%20paper.md)

The included setup program downloads the pinned Windows x64 Electron runtime from its official release and verifies it. Use a new report and export folder for each attempt. The exercise uses recorded evidence. The optional live collector is unsigned and Windows Application Control may block it.

## Could a game check a familiar file before it awarded a point?

I tried this with harmless files in two scripted rounds on one computer. In the 10 ordinary match trials the game withheld the point each time. It awarded all 20 points in the comparison trials. The part I wanted to understand was how much time the game spent waiting for its next update. These trials only cover the inputs I chose.

[Measurements and study design](cases/surge-detection/README.md) · [How the update interval affected timing](https://github.com/seaboose/Surge/blob/main/docs/insight-score-study.md)

| Paper | What I cover |
| --- | --- |
| [Insight DLL Implementation Plan](cases/surge-detection/papers/Insight%20DLL%20Implementation%20Plan.docx) | Why I chose a Windows library for the handoff between Insight and Surge. |
| [Insight and Surge – Detection Drill](cases/surge-detection/papers/Insight%20and%20Surge%20-%20Detection%20Drill.docx) | How I set up a controlled scoring decision and checked what happened. |
| [Insight and Surge – Project Report](cases/surge-detection/papers/Insight%20and%20Surge%20-%20Project%20Report.docx) | What I measured during the rounds and what I can conclude from those results. |

## License

Insight is copyright Sebastian Marquez and available under the [MIT License](LICENSE). Bundled components retain their own licenses. See the [third-party notices](Surge/THIRD-PARTY-NOTICES.txt).
