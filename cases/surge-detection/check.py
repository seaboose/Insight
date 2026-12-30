"""Recompute counts and timings from the portable trial measurements."""
import json
import math
from pathlib import Path
from statistics import median


SCENARIOS = {'match': 1, 'clean': 0, 'collision': 0, 'late': 1, 'error': -1}


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def check(name, rows):
    baseline = name == 'baseline'
    repetitions = 10 if baseline else 5
    expected_ids = {(case, i) for case in SCENARIOS for i in range(1, repetitions + 1)}
    ids = [(r['scenario'], r['repetition']) for r in rows]
    require(len(ids) == len(set(ids)) and set(ids) == expected_ids, f'{name}: incomplete or duplicate trials')
    for row in rows:
        case = row['scenario']
        start, end = row['score_before'], row['score_after']
        require(start == 0 and end in (0, 1), f'{name}/{case}: invalid score')
        require(row['scan_code'] == SCENARIOS[case], f'{name}/{case}: unexpected scanner result')
        require(0 <= row['scan_end_ms'] <= row['decision_ms'], f'{name}/{case}: scanner clock order')
        if baseline:
            require(row['due_frame'] - row['arrival_frame'] == 15, 'baseline deadline changed')
            require(row['award_frame'] == row['due_frame'], 'baseline settled on the wrong frame')
            before_deadline = row['decision_frame'] < row['due_frame']
        else:
            require(0 <= row['publish_start_ms'] <= row['publish_end_ms'], 'invalid publication bracket')
            require(row['publish_start_ms'] <= row['first_seen_ms'] <= row['scan_end_ms'], 'intake clock order')
            require(row['award_ms'] >= 250, 'score settled before the deadline')
            require(row['frame_intervals_ms'] and all(math.isfinite(v) and v > 0 for v in row['frame_intervals_ms']),
                    'invalid frame intervals')
            before_deadline = row['decision_ms'] < 250
        require((end == start) == (row['scan_code'] == 1 and before_deadline), 'score and deadline disagree')
        if case == 'late':
            require(row['decision_ms'] > row['award_ms'], 'late control did not follow point settlement')

    print(f'\n{name} ({len(rows)} trials)')
    for case in SCENARIOS:
        group = [row for row in rows if row['scenario'] == case]
        withheld = sum(row['score_after'] == row['score_before'] for row in group)
        print(f'  {case:<10} held {withheld}/{len(group)}, awarded {len(group) - withheld}/{len(group)}')
    matches = [r for r in rows if r['scenario'] == 'match']
    if baseline:
        decisions = [r['decision_ms'] for r in matches]
        print(f'  Matching trials, intake to decision: median {median(decisions):.3f} ms')
        return
    for event, label in [('first_seen_ms', 'observation'), ('decision_ms', 'decision')]:
        lower = [r[event] - min(r['publish_end_ms'], r['first_seen_ms']) for r in matches]
        upper = [r[event] - r['publish_start_ms'] for r in matches]
        print(f'  Matching trials, publication to {label}: median within {median(lower):.3f}–{median(upper):.3f} ms')
    frames = [v for row in rows for v in row['frame_intervals_ms']]
    print(f'  Active frame intervals: median {median(frames):.3f} ms ({len(frames)} intervals)')


if __name__ == '__main__':
    evidence = json.loads(Path(__file__).with_name('measurements.json').read_text(encoding='utf-8'))
    require(evidence['format'] == 'insight-surge-portable-trials-v1', 'unknown format')
    require(evidence['rule_version'] == 'insight-yara-draft-v2:5b00efeb70505687', 'unexpected rule identity')
    repeats = evidence['draft_repeated_wall_seconds']
    require(len(repeats) == 5 and all(math.isfinite(t) and t > 0 for t in repeats), 'invalid draft timings')
    print(f'Historical draft generation: median {median(repeats):.3f} s (5 fresh-process repeats)')
    for session in ('baseline', 'normal', 'busy'):
        check(session, evidence['sessions'][session])
