# Did the saved counter reading match?

I made a tiny counter example to show how I check another tool’s observation. The device in this example is fictional. I wrote its reading by hand so I could tell exactly which bytes should differ. This exercise uses Python 3.12 or later on Windows with the standard library.

## What can I verify?

From the repository root I run these commands in PowerShell.

```powershell
Set-Location Insight-Windows
$reading = '../examples/02-offline/reading.json'
$counter = '../examples/02-offline/counter.txt'
$preview = python -B -m insight observe $reading $counter | ConvertFrom-Json
$preview.observation
$preview.comparison
```

I check the reference file’s size and fingerprint first. In the preview, offset 8 means I skip eight bytes from the start of the file. The next two bytes are `3037`, which spell **07**. The saved reading contains `3038`, or **08**. I expect `different`. The file includes a final line feed, so saving a new copy with different line endings changes its identity.

## How do I pass the finding to another reader?

After checking the preview I choose a fresh name and supply a short interpretation. The last command independently checks the saved finding against the selected inputs.

```powershell
$out = Join-Path $env:TEMP ("counter-" + [guid]::NewGuid().ToString() + ".json")
python -B -m insight observe $reading $counter --reviewed $preview.observation_sha256 --finding "The saved display says 08 and the reference says 07." --limitations "I have one reading and cannot establish when it changed." --export $out
python -B -m insight observe $reading $counter --verify $out
$out
```

If the observation changes after I preview it, I have to read the new revision before I can use its fingerprint. Repeating the export with the same output name fails. I can send a reader the finding and the two original inputs to repeat the check.

## Does the old lab recording work?

From the same folder, I can also check a saved observation from Surge’s Windows collector. The DLL is a reference file. This check reads its saved bytes and needs no collector installation or disassembler.

```powershell
$capture = '../examples/02-surge-handoff/observation.jsonl'
$dll = '../examples/02-surge-handoff/lab_module_v2.dll'
python -B -m insight observe $capture $dll --surge-row 1
```

The first record covers nine bytes at address `0x1010` relative to the loaded module. In the DLL on disk, those bytes start at file offset `0x410` (1040 decimal). All nine match, so I expect `equal` for that range. I still can’t say whether the function ran.

To use the export and verification options above with this recording, keep `--surge-row 1` on each command. [Format and reader checks](../../docs/offline-exchange.md)
