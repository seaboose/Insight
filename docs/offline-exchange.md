# Verify a byte observation against a local file

You can check a complete byte range in Insight without installing the tool that recorded it. To verify an exported finding independently, another reader needs the same reference file and a trusted copy of the current observation.

[Example observation](../examples/02-offline/reading.json) · [Example file](../examples/02-offline/counter.txt)

## Required fields for a version 1 observation

Supply one UTF-8 JSON object of at most 65,536 bytes. Include each key in the table exactly once because the reader rejects duplicate and unexpected keys, even inside a finding. For numeric fields, use integers within the listed bounds. Booleans and non-finite values fail validation.

| Field | Version 1 rule |
| --- | --- |
| `schema`, `version` | The string `byte-observation` and the integer `1`. |
| `producer`, `id` | Each matches the full ASCII pattern `[a-z0-9][a-z0-9._-]{0,63}`. The producer assigns a stable ID within its own namespace. |
| `revision` | 1 through 2,147,483,647. Increment the revision when changing a reading under the same ID. |
| `sha256`, `size` | Lowercase hexadecimal SHA-256 of the entire reference file and its exact length in bytes, 1 through 67,108,864. |
| `offset` | Zero-based file offset. It must be nonnegative and the entire range must fit in the file. |
| `reference`, `observed` | Lowercase hex strings of equal length, each representing 1 through 64 complete bytes. The reference must equal the selected file slice. |

The caller supplies both file paths separately. Fields in the JSON cannot select a file or run a command. On Windows the reader accepts local paths and rejects links, network drives and device paths.

A preview returns the validated `observation` and its `observation_sha256` fingerprint. The `comparison` field reports `equal` or `different`. Previewing creates no case or finding.

## Verify the current revision and the finding checksum

To export a finding, supply the fingerprint of the observation you reviewed and choose a new local `.json` file. The export contains these required fields.

| Field | Version 1 rule |
| --- | --- |
| `schema`, `version` | The string `byte-finding` and the integer `1`. |
| `observation` | The complete observation object described above. |
| `comparison` | `equal` if the two byte strings match, otherwise `different`. |
| `finding`, `limitations` | Each contains 1 to 256 Unicode characters with no leading or trailing whitespace. Both must pass Python’s `str.isprintable()`. |
| `record_sha256` | Lowercase SHA-256 in hexadecimal, calculated from the other fields as shown below. |

1. Validate the embedded observation against the reference file. Compare each field with the current observation. A stale revision fails even when the reference bytes match.
2. Compare the two byte strings and check the declared result.
3. Remove only `record_sha256` from the finding. Compute the lowercase hexadecimal digest of the remaining object and compare it with the removed field. Apply the same encoding to the observation alone for the preview fingerprint.

```python
from hashlib import sha256
import json

def fingerprint(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(text.encode("utf-8")).hexdigest()
```

Key order and whitespace in the source JSON don’t affect the fingerprint. Preserve Unicode text without normalization. Anyone who replaces a record can recalculate its checksum, so a matching digest alone cannot establish its origin. Insight has no registry of producers or revisions.

## Map a saved Surge capture to a file offset

Supply `--surge-row` and a one-based record number on every operation to load the [collector adapter](../Insight-Windows/insight/surge_exchange.py). The standard reader works without it. Both paths use the same comparison and review checks.

The adapter accepts up to 1,000 records in a 1 MiB capture. It requires a single module and rejects duplicate capture identities. For a complete range it checks the DLL hash, maps the module-relative address to a file offset and verifies the reference bytes there.

For producer `surge`, the adapter uses the source row’s canonical hash as the observation ID. Changing the row changes its ID. Because the capture has no revision sequence, the revision stays at `1`.

Keep the original capture for follow-up because the command excludes partial ranges. Desktop note history and `insight.finding` v2 exports use a separate format. See the [historical guide](../examples/02-surge-handoff/Field%20guide.md) for the receiver that reads those exports.
