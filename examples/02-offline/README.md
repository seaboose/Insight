# The saved counter reads 08 while the file says 07

The final digit differs at file offset 9. I wrote this reading by hand for a fictional device, so the example can test a byte comparison without establishing when a real counter changed.

## Check the saved reading in PowerShell

Run these commands from the repository root on Windows with Python 3.12 or later. They use only the standard library.

```powershell
Set-Location Insight-Windows
$reading = '../examples/02-offline/reading.json'
$counter = '../examples/02-offline/counter.txt'
$preview = python -B -m insight observe $reading $counter | ConvertFrom-Json
$preview.observation
$preview.comparison
```

Insight checks the file’s size and fingerprint before comparing bytes. Starting at offset 8, the reference contains `3037` (07) while the saved reading contains `3038` (08). The comparison should report `different`. The final line feed counts toward the file fingerprint, so changing line endings changes the reference.

## Export a finding and check it against both inputs

Review the preview before exporting. The first command generates an unused output name in the temporary folder. The last Python command checks the exported finding against the original reading and counter.

```powershell
$out = Join-Path $env:TEMP ("counter-" + [guid]::NewGuid().ToString() + ".json")
python -B -m insight observe $reading $counter --reviewed $preview.observation_sha256 --finding "The saved display says 08 and the reference says 07." --limitations "I have one reading and cannot establish when it changed." --export $out
python -B -m insight observe $reading $counter --verify $out
$out
```

Insight refuses to overwrite an existing finding. If the observation changes, review it again and use its new fingerprint. Another reader needs the finding and both original inputs to repeat the check.

## Compare nine saved Surge bytes with the lab DLL

From the same folder, run the following check without installing the collector or a disassembler. Insight reads the DLL as a reference file.

```powershell
$capture = '../examples/02-surge-handoff/observation.jsonl'
$dll = '../examples/02-surge-handoff/lab_module_v2.dll'
python -B -m insight observe $capture $dll --surge-row 1
```

The first record covers nine bytes at module-relative address `0x1010`. They start at file offset `0x410` (1040 decimal) in the DLL. All nine bytes match, so the expected comparison is `equal`. This sample cannot tell me whether the function ran.

Keep `--surge-row 1` on each command when exporting or verifying a finding from this capture. [Format and reader checks](../../docs/offline-exchange.md)
