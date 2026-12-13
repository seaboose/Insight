"""Verify one saved byte observation and bind a review to its exact revision."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from .records import fields, integer, local_path, read_document, read_local, snapshot, version_one


MAX_ARTIFACT = 64 * 1024 * 1024


def fingerprint(record):
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256(canonical.encode("utf-8")).hexdigest()


def check_observation(record, data):
    fields(record, "schema", "version", "producer", "id", "revision", "sha256", "size",
           "offset", "reference", "observed")
    version_one(record)
    if record["schema"] != "byte-observation":
        raise ValueError("Expected a byte-observation record.")
    for key in ("producer", "id"):
        value = record[key]
        if not isinstance(value, str) or not re.fullmatch("[a-z0-9][a-z0-9._-]{0,63}", value):
            raise ValueError("Invalid producer or observation ID.")
    integer(record["revision"], 1, 2**31 - 1)
    size = integer(record["size"], 1, MAX_ARTIFACT)
    if size != len(data) or record["sha256"] != sha256(data).hexdigest():
        raise ValueError("The file size or SHA-256 differs from the observation.")
    offset = integer(record["offset"], 0, size - 1)
    reference, observed = record["reference"], record["observed"]
    for value in (reference, observed):
        if not isinstance(value, str) or not re.fullmatch("(?:[0-9a-f]{2}){1,64}", value):
            raise ValueError("Expected 1 to 64 bytes in lowercase hexadecimal.")
    if len(reference) != len(observed):
        raise ValueError("The saved ranges have different lengths.")
    end = offset + len(reference) // 2
    if end > size or data[offset:end].hex() != reference:
        raise ValueError("The reference range does not match this file.")
    return "equal" if reference == observed else "different"


def legacy_observation(path, data, number):
    """Convert one complete capture row. Older captures have no revision counter."""
    from .investigation import open_bytes
    from .surge_exchange import read_observations, verify_observation

    rows = read_observations(path, expected_module_size=len(data))
    integer(number, 1, len(rows))
    identities = {(row["session_id"], row["pid"], row["range_name"], row["phase"], row["captured_at"])
                  for row in rows}
    if len(identities) != len(rows) or len({row["source_sha256"] for row in rows}) != len(rows):
        raise ValueError("Duplicate capture identity.")
    if len({row["module_sha256"] for row in rows}) != 1:
        raise ValueError("Select a capture for one module.")
    row = rows[number - 1]
    if row["memory_status"] != "complete":
        raise ValueError("This exchange requires a complete observation.")
    case = open_bytes("reference", "", data)
    verify_observation(case, row)
    return dict(schema="byte-observation", version=1, producer="surge", id=row["source_sha256"],
                revision=1, sha256=case.digest, size=len(data), offset=case.image.offset(row["rva"], row["size"]),
                reference=row["reference_hex"], observed=row["observed_hex"])


def review(observation, comparison, finding, limitations):
    for text in (finding, limitations):
        if not isinstance(text, str) or not 1 <= len(text) <= 256 or not text.isprintable() or text.strip() != text:
            raise ValueError("Supply a finding and limitations, each 1 to 256 trimmed printable characters.")
    record = dict(schema="byte-finding", version=1, observation=observation, comparison=comparison,
                  finding=finding, limitations=limitations)
    record["record_sha256"] = fingerprint(record)
    return record


def verify_review(record, observation, data, comparison):
    fields(record, "schema", "version", "observation", "comparison", "finding", "limitations", "record_sha256")
    version_one(record)
    check_observation(record["observation"], data)
    if record["observation"] != observation:
        raise ValueError("The finding cites a different observation or revision.")
    if record != review(observation, comparison, record["finding"], record["limitations"]):
        raise ValueError("The finding format, comparison or checksum is incorrect.")


def save_new(path, record):
    path = local_path(path)
    if path.suffix.lower() != ".json" or path.exists() or path.is_symlink():
        raise ValueError("Choose a new local .json file.")
    payload = (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    output = NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        if os.name == "nt":
            os.rename(temporary, path)  # Windows refuses an existing destination.
        else:
            os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def add_command(commands):
    cmd = commands.add_parser("observe", help="check saved observations and review a byte range offline",
                              allow_abbrev=False)
    cmd.add_argument("observation", type=Path)
    cmd.add_argument("artifact", type=Path)
    cmd.add_argument("--surge-row", type=int, help="select a legacy capture record, starting at 1")
    action = cmd.add_mutually_exclusive_group()
    action.add_argument("--export", type=Path, help="save a finding to a new JSON file")
    action.add_argument("--verify", type=Path, help="check a finding against the current observation")
    cmd.add_argument("--reviewed", help="observation_sha256 from the preview you reviewed")
    cmd.add_argument("--finding")
    cmd.add_argument("--limitations")


def run(args):
    data = read_local(args.artifact, MAX_ARTIFACT)
    if args.surge_row is None:
        observation = read_document(snapshot(args.observation))
    else:
        observation = legacy_observation(args.observation, data, args.surge_row)
    comparison = check_observation(observation, data)
    digest = fingerprint(observation)
    if args.export is not None:
        if args.reviewed != digest:
            raise ValueError("Review this exact observation and revision before exporting.")
        record = review(observation, comparison, args.finding, args.limitations)
        save_new(args.export, record)
        return record
    if any(value is not None for value in (args.reviewed, args.finding, args.limitations)):
        raise ValueError("Review arguments require --export.")
    if args.verify is not None:
        record = read_document(snapshot(args.verify))
        verify_review(record, observation, data, comparison)
        return record
    return dict(observation=observation, comparison=comparison, observation_sha256=digest)
