# A delayed file match cost Surge the chance to withhold a point

Surge withheld the point in all 20 trials where a known match arrived in time. I delayed delivery of the same result in 20 more trials and the player kept every point. Insight had identified the file correctly in both cases.

I ran 100 trials with harmless files in an earlier game build called **Surge Movement Lab**. Insight scanned the files without running them. A separate test had shown that an earlier rule could mistake ordinary data for executable code. I kept that look-alike file in the study to test the revised rule.

## How the rule distinguished code from ordinary data

I used Ghidra in Insight to find two strings used by the same function. My YARA 4.6.0 rule required both strings, plus a sequence of bytes from the start of that function in a section marked executable. The look-alike file stored the pattern as ordinary data.

Creating and checking a draft rule took a median of 24.987 seconds over five earlier benchmark runs. The game trials used a rule Insight already had, so those 24.987 seconds never entered the decision times.

## The first 50 trials used a 15-update deadline

In a standalone Unreal Engine 5.8.4 test world, Surge allowed 15 updates after intake for a result to affect the score. The median time from intake to a decision on an ordinary match was 49.968 ms.

| Condition | Points withheld | Points awarded |
| --- | ---: | ---: |
| Known match | 10 | 0 |
| Clean comparison | 0 | 10 |
| Clean look-alike | 0 | 10 |
| Delayed match | 0 | 10 |
| Invalid input | 0 | 10 |

## What I observed in the two rounds

The median wait for Surge to notice the file grew from about 4 ms to 20 ms when I added 24 ms of work to each active game update. Starting the clock when Insight received the file would have hidden that delay.

For the remaining 50 trials I ran two Spillway Easy rounds from seed 1337 with a 60 fps cap. Both gave Surge 250 ms from the start of each trial. A worker renamed the completed file to publish it, and Surge checked for arrivals once per update.

| Surge outcome or timing | Normal round | Busy round |
| --- | ---: | ---: |
| Point withheld for a known match | 5/5 | 5/5 |
| Point awarded for a clean file or harmless look-alike | 10/10 | 10/10 |
| Point awarded before a deliberately delayed match arrived | 5/5 | 5/5 |
| Empty file produced a scan error and the point was awarded | 5/5 | 5/5 |
| Time until Surge noticed the matching file, median | 3.725–4.353 ms | 19.364–20.045 ms |
| Time until Surge decided on the matching file, median | 53.388–54.036 ms | 70.980–71.660 ms |
| Time between Surge updates, median | 16.403 ms (403 intervals) | 25.633 ms (252 intervals) |

I timed both ends of the rename. The file became visible somewhere between them, or by the first observation if Surge saw it before the rename returned. Those bounds give the ranges in the two timing rows.

I reused the same files on one Windows computer with graphics off. These trials can’t estimate false alarms across ordinary files or the response time during live play. The [supporting records](additional-evidence.md) separate the earlier file-write experiment from the scoring trials.

## Recheck the numbers

Run the [checker](check.py) from this folder with Python 3.8 or newer. It uses only the standard library.

```console
python check.py
```

The checker compares each score with Insight’s answer at the deadline, then recalculates the counts and medians from the [recorded measurements](measurements.json). Each source record has a SHA-256 fingerprint for anyone with the original. Replaying the game itself requires the development build.

### Fields in measurements.json

| Recorded field | How to read it |
| --- | --- |
| `draft_first_wall_seconds`, `draft_repeated_wall_seconds` | Elapsed seconds for the earlier rule-creation test. The five repeats give the reported median. The first run is listed separately. |
| `scenario`, `repetition` | The condition and its trial number within the session. |
| `scan_code` | 1 means match, 0 means no match, and −1 means scan error. |
| `score_before`, `score_after` | Starting and final test scores. Each trial starts at zero. |
| `scan_end_ms`, `decision_ms`, `award_ms` | Milliseconds from trial start until Insight returned its answer, Surge accepted it, and Surge settled the point. |
| `arrival_frame`, `due_frame`, `decision_frame`, `award_frame` | In the standalone test, the Surge update when the file arrived, the point was due, the decision arrived, and the score was settled. |
| `publish_start_ms`, `publish_end_ms`, `first_seen_ms` | Time at the start and end of the rename, and when Surge first saw the completed file. |
| `frame_intervals_ms` | Individual times between Surge updates while a trial was active. The table includes all such intervals in each round. |
