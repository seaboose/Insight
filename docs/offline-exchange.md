# How can two tools check the same bytes?

I chose a single complete byte range in a local file as the common unit. A producer can write an observation with a JSON library. I can preview it in Insight and export a finding after review. A reader can check that finding without installing Insight. [Example observation](../examples/02-offline/reading.json) · [Example file](../examples/02-offline/counter.txt)

## What goes in an observation?

I use a single UTF-8 JSON object of at most 65,536 bytes. The table lists every required key. Readers reject repeated keys, extra keys and missing keys, including inside a finding. Numbers are integers in the specified bounds. Fractions, booleans and non-finite numbers are invalid.

| Field | Version 1 rule |
| --- | --- |
| `schema`, `version` | The string `byte-observation` and the integer `1`. |
| `producer`, `id` | Each matches the full ASCII pattern `[a-z0-9][a-z0-9._-]{0,63}`. The producer assigns a stable ID within its own namespace. |
| `revision` | 1 through 2,147,483,647. I increment this when I change a reading under the same ID. |
| `sha256`, `size` | Lowercase hexadecimal SHA-256 of the entire reference file and its exact length in bytes, 1 through 67,108,864. |
| `offset` | Zero-based file offset. It must be nonnegative and the entire range must fit in the file. |
| `reference`, `observed` | Lowercase hex strings of equal length, each representing 1 through 64 complete bytes. The reference must equal the selected file slice. |

I choose both input paths outside the document. A reader treats all fields as data. None can select a file to open or a command to run. The Windows reader checks local file paths and rejects device paths, network drives and links. A preview prints the validated `observation`, its `observation_sha256` and the `comparison`, either `equal` or `different`. It creates no case or finding.

## How do I check a finding?

The export requires the reviewed observation fingerprint and an explicit new local JSON destination. The schema is `byte-finding` and the version is integer `1`. The other required keys are `observation` (the full object above), `comparison`, `finding`, `limitations` and `record_sha256`. Each free-text field must be trimmed, printable as defined by Python's `str.isprintable()`, and 1 to 256 Unicode characters long.

1. I validate the embedded observation against the actual file and compare every field with the current observation supplied by the reader. A stale revision fails, even if the reference bytes happen to match.
2. I compare the two byte strings myself and check the declared result.
3. I remove only `record_sha256` from the finding, hash the remaining object and compare my lowercase hexadecimal digest with that field. I use the same encoding to compute the preview fingerprint over the observation alone.

```python
from hashlib import sha256
import json

def fingerprint(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(text.encode("utf-8")).hexdigest()
```

Whitespace and key order in the original file are immaterial. I preserve Unicode text without normalization. The checksum detects discrepancies. Anyone able to replace a record can also recalculate its checksum. I need a trusted current observation to establish freshness. Insight has no global registry of revisions or producer identities.

## How does the older capture map to this format?

I keep the collector-specific checks in `Insight-Windows/insight/surge_exchange.py`. The standard command reads a byte observation directly. It loads the adapter only when I supply `--surge-row`. Both routes use the same comparison and review checks. The adapter can read saved files without installing the collector. It does not reproduce the old receiver.

I select a one-based record with `--surge-row` on every operation. Insight uses the existing capture parser with a 1 MiB limit and up to 1,000 records. I require a single module and reject duplicate capture identities. A selected complete range must match the DLL hash and reference bytes. I map the module-relative address to a file offset using Insight’s existing Windows file reader. The producer is `surge`. The ID is the existing canonical source-row hash and the revision is 1 because the capture carries no revision sequence. A changed source row has a different ID.

The desktop retains its existing note history and older `insight.finding` v2 exports. The command-line exchange covers a narrower question. It omits partial captures and keeps the original files available for a fuller review. I use the [historical guide](../examples/02-surge-handoff/Field%20guide.md) when I need the old receiver.
