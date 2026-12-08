# Can a game recognize a known file before it awards a point?

I wanted to know whether recognizing a known file could stop an unwanted action before a player’s score changed. A mistaken match matters just as much to the player who loses a point they earned. I built a Windows tool to recognize patterns in files without running them. I called it **Insight**. I also built a game that can run a round repeatedly and record the score. I named it **Surge Movement Lab**, or **Surge** for short. For this experiment, I gave Insight harmless files and watched what Surge did with the answer.

## How I ran the experiment

In Insight, I used a tool for examining compiled code, **Ghidra**, to find two pieces of text used by the same function. I used a sequence of bytes from the start of that function to finish the rule for a pattern scanner, **YARA 4.6.0**. For a match, both pieces of text had to be present, and the byte sequence had to sit in a part of the file marked as code the computer could run. In an earlier benchmark, I timed five separate runs that each created and checked a draft rule on a harmless file. The middle time, or median, was **24.987 seconds**. For the Surge trials, Insight already had the rule.

I first ran Surge in a standalone test world using **Unreal Engine 5.8.4**, the game development software I used to build Surge. I gave Surge 15 updates to act on each file while Insight scanned it in the background. I ran each condition ten times. Surge withheld all 10 points for ordinary matches and awarded all 20 for the two clean files. One clean file was a look-alike that stored the patterns as ordinary data. The median time for an ordinary matching decision was **50.0 ms**. I also delayed 10 matches and supplied 10 invalid inputs. Under my test policy the player kept the point in each of those trials.

For the two Spillway Easy rounds, I used the same starting number (seed 1337) to repeat the game setup. I capped Surge at 60 frames per second and set a 250 ms deadline from the start of each trial. A separate worker finished writing the file, then renamed it so Surge could see it. Surge checked for arrivals once per update. In the busy round I added 24 ms of extra work to each update while a trial was active.

## What I observed in the two rounds

When I let Insight’s match reach Surge normally, Surge withheld the point in **10 of 10 trials** with the known file. It awarded the point in **20 of 20 trials** with the clean comparisons. For the matching file, I timed the wait from the moment it became visible until Surge made its decision. The median was about **54 milliseconds** in the normal round. In the busy round it was **71 milliseconds**.

| Surge outcome or timing | Normal round | Busy round |
| --- | ---: | ---: |
| Point withheld for a known match | 5/5 | 5/5 |
| Point awarded for a clean file or harmless look-alike | 10/10 | 10/10 |
| Point awarded before a deliberately delayed match arrived | 5/5 | 5/5 |
| Empty file produced a scan error and the point was awarded | 5/5 | 5/5 |
| Time until Surge noticed the matching file, median | 3.725–4.353 ms | 19.364–20.045 ms |
| Time until Surge decided on the matching file, median | 53.388–54.036 ms | 70.980–71.660 ms |
| Time between Surge updates, median | 16.403 ms (403 intervals) | 25.633 ms (252 intervals) |

I could observe the start and end of the rename, but the file became visible somewhere in between. If Surge saw the file before the rename returned, that observation gave me an earlier upper bound. This is why I report a range for the median wait from the file becoming visible.

Surge took about 4 ms to notice the file in the normal round and about 20 ms in the busy round. If I had started the timer when Insight received the file, I would have missed that wait. The score also caught something a timing figure alone could hide. When I deliberately delayed a correct match, Surge had already awarded the point by the time it received Insight’s result.

I ran these rounds without graphics on one Windows computer, using the same files each time. I would need a wider range of files and measurements during actual play to say how often a player might lose a point unfairly or how quickly Surge could stop a real disruption.

## Recheck the numbers

I included a [results checker](check.py) so you can repeat my calculations with the Python interpreter, version 3.8 or newer. Keep the folder together and run the command below. It uses only the standard library.

```console
python check.py
```

I kept the [recorded measurements](measurements.json) with the checker. It compares each Surge score with Insight’s answer at the deadline, then recalculates the counts and medians. I included a fingerprint (SHA-256) of each original record so a reader with the original can verify its identity. To rerun the experiment, you need the Insight and Surge source code and the Windows tools for Unreal Engine. The Surge test runner uses the same benign files and rule.

### Field reference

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
