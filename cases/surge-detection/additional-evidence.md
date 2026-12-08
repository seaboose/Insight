# Supporting records for the Insight and Surge study

I used three earlier checks to decide whether I could trust the score and its timing in Surge. I have included the results here alongside the design of the scoring trials. All measurements come from the December 7, 2026 development experiments.

## Standalone file write

Before I used Surge, I gave a separate test app 250 milliseconds to stop a file write. I tried each harmless file 10 times with each rule. The table counts writes the app stopped.

| File | Earlier rule | Revised rule |
| --- | ---: | ---: |
| Known sample | 10/10 | 10/10 |
| Clean comparison | 0/10 | 0/10 |
| Clean look-alike with the pattern stored as ordinary data | 10/10 | 0/10 |

For the ordinary matched trials with the revised rule, the median response time was 20.4982 ms and the slowest was 21.7248 ms. In a separate trial I delayed the response deliberately. The local alert arrived at 22.8718 ms. The app checked the scheduled action at 250.9559 ms and wrote the file. It made its response decision at 323.4223 ms.

## Surge automated checks

Before the scoring drill, 6 automated checks passed in the Surge development editor. The test report recorded 0 failures and 0 passes with warnings.

| Recorded test name | Outcome |
| --- | --- |
| `Survive.Attacks.PairedDrills` | Success |
| `Survive.Attacks.SeedIndependence` | Success |
| `Survive.Movement.FixedArenaPaths` | Success |
| `Survive.Recording.LocalDataRoot` | Success |
| `Survive.Recording.StatusIdentityAndBounds` | Success |
| `Survive.Study.IsolatedActionFile` | Success |

## Scripted round replay

I exported and reopened 72 scripted rounds using Surge 0.4.13-local.1. The check counted 86,973 records and confirmed that the reopened evidence matched the original. When it encountered the same 72 rounds again it skipped the duplicates. I used this collection to check recording and replay before the scoring experiment. The two measured file-arrival rounds are a separate dataset.

## Scheduled point design

I planned ten trials per case for five conditions. Surge made one point due 15 game updates after controlled intake, with 60 updates per second requested. Only a timely match should withhold the point. Surge should award it for either clean comparison, a deliberately late match or an invalid scan. I measured elapsed time separately from the frame deadline. The [trial measurements](measurements.json) contain the scores and frame numbers for every trial under `sessions.baseline`.

## File arrival design

I planned two headless Spillway Easy rounds from seed 1337, with five trials per condition in each round. I scheduled one point 250 ms from the start of each trial. A worker published each completed file by renaming it. Surge checked for its arrival once per update, then sent the scan to a background worker. In the busy round I scheduled an extra 24 ms of game-thread work per active update. I recorded both ends of the rename so the wait from publication to discovery could be reported as an interval. [Results for both rounds](README.md#what-i-observed-in-the-two-rounds)

## Rechecking the scores

From the folder containing the [recorded measurements](measurements.json) and the [checker](check.py), run `python check.py` with Python 3.8 or newer. This recalculates the baseline and two-round results from the saved data. Running the game itself requires the development projects and Windows build tools. The [Surge study guide](https://github.com/seaboose/Surge/blob/main/docs/insight-score-study.md) describes the game-side experiment.

## Source fingerprints

Each SHA-256 value identifies the exact local source used for this summary. A reader who holds the same original can compare its fingerprint.

| Source | SHA-256 |
| --- | --- |
| Standalone file-write receipt | `7a704ab67580b20f8d4991902313ba8d9a9b7a83ae715aed6a6500238375a561` |
| Surge automated checks | `59d226bf6fd597ebec612c5d4ca284c2c806c8b8654092adcec14984575bd827` |
| Scripted round replay check | `59da1055120281049d7930ec8eb3410b94183e108a8b110252915a50071e495d` |
| Scheduled point protocol | `100ebb085fea10744313cee32bd3c9e58f148f30e1a21ac40008355158b9992d` |
| File arrival protocol | `61c9ca19208e1b0a247eb85501f2c6495593c4ba4d290b89f163fd090cdcaa8c` |
