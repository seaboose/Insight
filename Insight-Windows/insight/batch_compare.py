"""Score saved answers to the owned batch exercise without executing input."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from .records import fields, read_document, snapshot


COUNTS = [0, 1, 2, 3, 4, 5, 6, 7, 4294967295]
EXPECTED = [False, False, True, True, True, True, False, False, False]
PACKET = {
    "protocol": "batch/1",
    "signature": "Windows x64. unsigned 32-bit count in ECX, Boolean result in AL.",
    "listing": ["0  8D 41 FE  lea eax,[rcx-2]", "3  83 F8 03  cmp eax,3",
                "6  0F 96 C0  setbe al", "9  C3        ret"],
    "counts": COUNTS,
    "task": "Return one JSON object with decisions (nine Booleans in order), adjustment "
            "(signed constant added modulo 2^32) and condition (one of u<, u<=, u>, u>=, "
            "s<, s<=, s>, s>= applied to the adjusted value and 3). u means unsigned, s signed.",
}


def score_reply(raw):
    row = dict(reply_sha256=sha256(raw).hexdigest(), status="invalid", decisions=None,
               correct=None, justification=None)
    try:
        answer = read_document(raw)
        fields(answer, "decisions", "adjustment", "condition")
    except ValueError:
        return row
    decisions = answer["decisions"]
    adjustment, condition = answer["adjustment"], answer["condition"]
    if (type(decisions) is not list or len(decisions) != len(COUNTS)
            or any(type(x) is not bool for x in decisions)
            or type(adjustment) is not int or not -(2**31) <= adjustment < 2**31
            or condition not in ("u<", "u<=", "u>", "u>=", "s<", "s<=", "s>", "s>=")):
        return row
    hits = sum(a == b for a, b in zip(decisions, EXPECTED, strict=True))
    checks = {"adjustment": adjustment == -2, "condition": condition == "u<="}
    return dict(row, status="correct" if hits == len(COUNTS) else "wrong", decisions=decisions,
                correct=hits, adjustment=adjustment, condition=condition,
                justification=dict(points=sum(checks.values()), checks=checks))


def history(initial, revision=None):
    stages = {"initial": score_reply(initial)}
    if revision is not None:
        stages["revision"] = score_reply(revision)
    return stages


def controls():
    def fixture(condition):
        # Deliberately use a signed comparison first. Both stages subtract two.
        values = [(count - 2) % 2**32 for count in COUNTS]
        if condition == "s<=":
            values = [v if v < 2**31 else v - 2**32 for v in values]
        return json.dumps(dict(decisions=[v <= 3 for v in values],
                               adjustment=-2, condition=condition)).encode()
    return history(fixture("s<="), fixture("u<="))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--packet", action="store_true")
    mode.add_argument("--controls", action="store_true")
    mode.add_argument("--initial", type=Path)
    parser.add_argument("--revision", type=Path)
    args = parser.parse_args()
    if args.revision and not args.initial:
        parser.error("A revision requires an initial reply.")
    if args.packet:
        result = PACKET
    else:
        try:
            stages = controls() if args.controls else history(
                snapshot(args.initial), snapshot(args.revision) if args.revision else None)
        except (OSError, ValueError):
            parser.error("Choose readable local replies up to 64 KiB.")
        result = dict(protocol=PACKET["protocol"], counts=COUNTS, expected=EXPECTED, stages=stages,
                      source="synthetic controls" if args.controls else "unverified saved answers")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
