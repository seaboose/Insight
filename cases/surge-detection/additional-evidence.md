# The revised rule stopped blocking the clean look-alike

The earlier rule blocked every write of a clean file that stored the pattern as ordinary data. The revised rule let all ten writes through and still blocked all ten writes of the known sample. These checks preceded the Surge scoring trials on December 7, 2026.

<a name="standalone-file-write"></a>

## Writes stopped within the 250 ms deadline

I ran a separate test app with ten attempts per file for each rule. The table counts blocked writes.

| File | Earlier rule | Revised rule |
| --- | ---: | ---: |
| Known sample | 10/10 | 10/10 |
| Clean comparison | 0/10 | 0/10 |
| Clean look-alike with the pattern stored as ordinary data | 10/10 | 0/10 |

For ordinary matches the revised rule took a median of 20.4982 ms and a maximum of 21.7248 ms. In a separate trial I deliberately delayed the response. The local alert arrived at 22.8718 ms, but the app wrote the file at its scheduled check (250.9559 ms). It decided how to respond at 323.4223 ms.

<a name="surge-automated-checks"></a>

## Six Surge editor checks passed before the scoring trials

The test report recorded no warnings.

| Recorded test name | Outcome |
| --- | --- |
| `Survive.Attacks.PairedDrills` | Success |
| `Survive.Attacks.SeedIndependence` | Success |
| `Survive.Movement.FixedArenaPaths` | Success |
| `Survive.Recording.LocalDataRoot` | Success |
| `Survive.Recording.StatusIdentityAndBounds` | Success |
| `Survive.Study.IsolatedActionFile` | Success |

<a name="scripted-round-replay"></a>

## Reopening 72 scripted rounds preserved 86,973 records

Surge 0.4.13-local.1 reopened all 72 exports with the original evidence intact and skipped every duplicate on a second pass. The two rounds where I measured file arrivals used separate recordings.

<a name="scheduled-point-design"></a>

## Scoring after 15 updates

I requested 60 updates per second and scheduled ten trials for each of five conditions. Surge was to withhold the point only if a match arrived within 15 updates of intake. I measured elapsed time separately. The [saved baseline](measurements.json) lists scores and frame numbers for each trial under `sessions.baseline`.

<a name="file-arrival-design"></a>

## Scoring 250 ms after the trial began

I planned two headless Spillway Easy rounds from seed 1337 with five trials per condition in each round. A worker published the completed file by renaming it. Surge checked for arrivals once per update and sent the scan to a background worker.

The busy round added 24 ms of game-thread work to each active update. Recording both ends of the rename let me put [bounds on the delay before Surge saw the file](README.md#what-i-observed-in-the-two-rounds).

<a name="rechecking-the-scores"></a>

## Recalculate scores from the saved data

From the folder containing the [measurements](measurements.json) and [checker](check.py), run `python check.py` with Python 3.8 or newer. Running the game itself requires the development projects and Windows build tools. The [Surge study guide](https://github.com/seaboose/Surge/blob/main/docs/insight-score-study.md) describes the game-side experiment.

## SHA-256 fingerprints of the original records

Readers with the same local sources can compare their fingerprints against these values.

| Source | SHA-256 |
| --- | --- |
| Standalone file-write receipt | `7a704ab67580b20f8d4991902313ba8d9a9b7a83ae715aed6a6500238375a561` |
| Surge automated checks | `59d226bf6fd597ebec612c5d4ca284c2c806c8b8654092adcec14984575bd827` |
| Scripted round replay check | `59da1055120281049d7930ec8eb3410b94183e108a8b110252915a50071e495d` |
| Scheduled point protocol | `100ebb085fea10744313cee32bd3c9e58f148f30e1a21ac40008355158b9992d` |
| File arrival protocol | `61c9ca19208e1b0a247eb85501f2c6495593c4ba4d290b89f163fd090cdcaa8c` |
