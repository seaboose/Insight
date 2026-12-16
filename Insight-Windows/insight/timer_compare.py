"""Read-only comparison of local timer archives. Never invokes a model."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import perf_counter_ns

from . import blind
from .cooldown import load_case, score
from .records import read_document, snapshot


CASE = "b2a86948cd6d5c64dba622f1423c36b8d99e3823f99928bb8c0374e10046b462"
BASELINE = "b712d5b7d09bcd24fd2b51c4030d703dc46271f5c93253eea7b4ba792b8bd5c5"
EXPECTED = [False, True, True] * 3


def evaluate(case, answer, offsets):
    """Invalid answers have no predictions. Damaged archives fail before this step."""
    result = dict(status="invalid", expression=None, predictions=None, passed=None, wrong=None)
    try:
        blind.validate_answer(answer, offsets)
    except ValueError:
        return result
    if answer["outcome"] != "submitted":
        return dict(result, status=answer["outcome"])
    expression = answer["expression"]
    outputs = score(expression, case)["outputs"]
    wrong = [i for i, (actual, expected) in enumerate(zip(outputs, EXPECTED, strict=True))
             if actual != expected]
    return dict(status="wrong" if wrong else "correct", expression=expression,
                predictions=outputs, passed=len(EXPECTED)-len(wrong), wrong=wrong)


def disagreement(first, second):
    if first["predictions"] is None or second["predictions"] is None:
        return None
    return [i for i, (a, b) in enumerate(zip(first["predictions"], second["predictions"], strict=True))
            if a != b]


def controls(case):
    def check(expression, outcome="submitted"):
        answer = dict(expression=expression, outcome=outcome, reason="Synthetic check.", citations=[])
        return evaluate(case, answer, set())

    initial = check("now > deadline")
    revision = check("now >= deadline")
    return dict(source="synthetic fixtures only", initial=initial, revision=revision,
                changed=disagreement(initial, revision), invalid=check("now plus deadline"),
                timeout=check(None, "timed_out"), abstention=check(None, "abstained"))


def archive(root, case, seen_requests):
    report = blind.verify_runner_events(root, root / "events")
    manifest = blind.read_manifest(root)
    if manifest["case_sha256"] != case.digest or manifest["settings"] != report["settings"]:
        raise ValueError("Timer inputs or settings changed.")
    weights = set()
    builds = {}
    for trial in report["trials"]:
        slot = trial["packet"]
        task = blind.packet(root, slot)
        offsets = {row["offset"] for row in task["listing"]}
        stages = {}
        for stage in trial["stages"]:
            name, usage = stage["stage"], stage["usage"]
            stream = snapshot(root / "events" / f"{slot}-{name}.jsonl")
            if sha256(stream).hexdigest() != usage["runner_receipt_sha256"]:
                raise ValueError("Runner log changed during comparison.")
            event = read_document(stream.splitlines()[0])
            if event["type"] != "local.request":
                raise ValueError("Expected local runner receipts with a model fingerprint.")
            if event["request_id"] in seen_requests:
                raise ValueError("Reused request identity.")
            seen_requests.add(event["request_id"])
            weights.add(event["model_sha256"])
            result = evaluate(case, stage["answer"], offsets)
            if stage["hidden"] and (stage["hidden"]["outputs"] != result["predictions"]
                                    or stage["hidden"]["passed"] != result["passed"]):
                raise ValueError("Fixed answer key disagrees with the archived score.")
            stages[name] = dict(result, citations=stage["answer"]["citations"],
                                reason=stage["answer"]["reason"], request_sha256=event["request_sha256"],
                                reply_sha256=usage["raw_reply_sha256"], elapsed_ms=usage["elapsed_ms"],
                                input_tokens=usage["input_tokens"], output_tokens=usage["output_tokens"])
        if set(stages) != {"initial", "revision"}:
            raise ValueError("Each build needs an initial and a revision receipt.")
        builds[trial["build"]] = dict(manifest["slots"][slot], stages=stages,
                                     changed=disagreement(stages["initial"], stages["revision"]))
    if len(weights) != 1:
        raise ValueError("Model fingerprint changed between requests.")
    return dict(model=report["settings"]["model"], model_sha256=weights.pop(),
                settings=report["settings"], pair_seal_sha256=report["pair_seal_sha256"],
                recorded_elapsed_ms=sum(s["elapsed_ms"] for b in builds.values() for s in b["stages"].values()),
                inference_peak_bytes=None, builds=builds)


def inspect_reply(case, build, path):
    """Diagnose a saved, unsealed answer without counting it as model evidence."""
    manifest = blind.read_manifest(blind.DEFAULT_TRIAL)
    slot = next(key for key, value in manifest["slots"].items() if value["build"] == build)
    offsets = {row["offset"] for row in blind.packet(blind.DEFAULT_TRIAL, slot)["listing"]}
    raw = snapshot(path)
    try:
        answer = read_document(raw) if len(raw) <= manifest["settings"]["max_reply_bytes"] else {}
    except ValueError:
        answer = {}
    # Only a runner event can establish a timeout.
    if answer.get("outcome") == "timed_out":
        answer = {}
    return dict(source="unverified reply", build=build, reply_sha256=sha256(raw).hexdigest(),
                result=evaluate(case, answer, offsets))


def compare(extra=(), include_controls=False, reply=None):
    case = load_case()
    if case.digest != CASE:
        raise ValueError("The fixed timer case has changed.")
    points = [(d+t, d) for d in case.deadlines for t in (-case.delta, 0, case.delta)]
    inputs = [dict(now=now, deadline=d, expected=expected)
              for (now, d), expected in zip(points, EXPECTED, strict=True)]
    requests = set()
    baseline = archive(blind.DEFAULT_TRIAL, case, requests)
    if baseline["pair_seal_sha256"] != BASELINE:
        raise ValueError("Unexpected baseline seal.")
    # Retrospective review of these exact sealed texts only. Never grade new prose by keyword.
    for build in baseline["builds"].values():
        for stage in build["stages"].values():
            stage["justification"] = dict(rubric="timer-review/1", source="Codex review",
                                          final_flag_dependency=True, operand_order=False, points=1)
    models = {baseline["model_sha256"]}
    comparisons = []
    for root in extra:
        other = archive(root, case, requests)
        if other["model_sha256"] in models:
            raise ValueError("A second model must have distinct weights.")
        models.add(other["model_sha256"])
        if dict(other["settings"], model=baseline["model"]) != baseline["settings"]:
            raise ValueError("Protocol settings differ beyond the model name.")
        differences = {}
        for build, ref in baseline["builds"].items():
            peer = other["builds"][build]
            differences[build] = {stage: disagreement(row, peer["stages"][stage])
                                  for stage, row in ref["stages"].items()}
        comparisons.append(dict(archive=other, disagreements=differences))
    return dict(protocol="timer-comparison/1", input_protocol="insight-blind/1", case_sha256=case.digest,
                inputs=inputs, baseline=baseline, comparisons=comparisons,
                unsealed=inspect_reply(case, *reply) if reply else None,
                synthetic_controls=controls(case) if include_controls else None)


def peak_bytes():
    if sys.platform == "win32":
        import ctypes as c
        class Counters(c.Structure):
            _fields_ = [("size", c.c_ulong), ("faults", c.c_ulong), ("peak", c.c_size_t),
                        ("remaining", c.c_size_t * 7)]
        info = Counters()
        current = c.c_void_p(-1)
        if c.windll.psapi.GetProcessMemoryInfo(current, c.byref(info), c.sizeof(info)):
            return info.peak
    elif sys.platform in ("linux", "darwin"):
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak * 1024 if sys.platform == "linux" else peak
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", action="append", default=[], type=Path,
                        help="additional sealed local timer folder with events/ (repeatable)")
    parser.add_argument("--controls", action="store_true", help="include labeled synthetic checks")
    parser.add_argument("--check-reply", nargs=2, metavar=("BUILD", "FILE"),
                        help="inspect one unsealed plain or encoded answer separately")
    args = parser.parse_args()
    if args.check_reply and args.check_reply[0] not in ("plain", "encoded"):
        parser.error("choose plain or encoded")
    start = perf_counter_ns()
    try:
        report = compare(args.archive, args.controls, args.check_reply)
    except (ValueError, OSError, TypeError, KeyError, AttributeError) as error:
        message = str(error) if isinstance(error, ValueError) else "Invalid or inaccessible local evidence."
        print("Comparison rejected:", message, file=sys.stderr)
        return 2
    report["offline_evaluation"] = dict(elapsed_ns=perf_counter_ns()-start, process_peak_bytes=peak_bytes())
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
