# What changed when I separated Insight?

I want a reader to check one claim against the bytes that support it. In the public preview, the second exercise depended on a special build of another application I made, Surge. Someone using the standard release could follow the instructions and still never find the required menu commands.

I kept the original release and its instructions available for [historical reproduction](../examples/02-surge-handoff/Field%20guide.md). I removed the bundled application from the active tree. The first exercise uses the saved cooldown listings. The [second exercise](../examples/02-offline/README.md) uses a small text file and a saved reading that another tool can produce.

## What did I count?

I compared [Insight at f630f43](https://github.com/seaboose/Insight/tree/f630f43052af1b56f012ef3dacd5efec23e8c23c) with [Surge at d308ead](https://github.com/seaboose/Surge/tree/d308ead2e1a7b84456bb5354fa23617f27fb541c). Of Insight's 192 paths, 84 belonged to the companion application. After dropping the leading `Surge/` from their names, 53 had counterparts in Surge. Forty had identical Git blob IDs. Thirteen differed. The special receiver is one reason a same-name file can behave differently.

I counted physical source lines, including comments and blank lines, to describe the maintenance surface. I excluded generated renderer output, installed software and evidence files. Source size alone cannot establish who wrote a line.

| Source scope | Files | Lines |
| --- | ---: | ---: |
| Windows workbench at f630f43, including the launcher and Java script | 68 | 14,418 |
| Same workbench with the offline command and adapter checks | 69 | 14,578 |
| Candidate Windows tests | 3 | 252 |
| Existing historical measurement checker | 1 | 69 |
| Removed companion source and build scripts, outside the generated renderer | 51 | 10,846 |

I counted Python and the Windows Python launcher plus the Java script for Insight. For the companion I included Python and CommonJS sources, the command launcher, native C++ and assembly sources, module definitions and the CMake file. The original workbench package contained two format validators with byte-identical copies under the companion. Each now has one implementation here. Only copies of the license still share exact file content with the independent Surge snapshot.

## Was any code unused?

I followed Python imports from the desktop and command entry points and checked references by name. The Windows runtime worker initially looked disconnected because its caller locates it by filename. I found the reference in `runtime_capture.py`. Two small public wrappers, `stack_frame.project_region` and `workspace_evidence.file_window`, had no callers in this tree. I kept them because I could verify only the callers in this repository. Comparing Python function bodies of at least ten physical lines by syntax tree found no exact repeated bodies. Similar logic expressed differently can escape this check.

## How can I review the decisions?

The first public release arrived as a snapshot. I kept that history. Starting at f630f43, I separated the companion and retained the sample license first. I then added the offline format with its command tests. The next change moved Windows automation to the workbench and added the native tutorial check. The final documentation records how to repeat the comparison.

```powershell
git log --reverse --oneline f630f43..HEAD
git diff --stat f630f43..HEAD
git diff f630f43..HEAD -- Insight-Windows/insight
Set-Location Insight-Windows
python -E -B -m unittest discover -s tests -v
```

## What did I verify locally?

I used OpenAI Codex to implement these changes and run the automated checks. The local Windows run used Python 3.15.2. All ten tests passed. The desktop test opened the two examples in a temporary casebook, checked the decision instructions and revealed the sealed pair. A first test expected eight instructions in the encoded routine. The listing had nine. I corrected the test to check the particular offsets and operations the field guide asks about.

The counter example showed a difference at offset 8. The retained lab recording matched nine bytes at offset 1040. Both went through preview, export and verification. Rejected observations left the saved note revisions and selection intact. An interrupted write produced no partial finding. A competing writer kept its file.

The offline replay scored 9/9 on the plain build and 6/9 followed by 9/9 on the encoded build. The separate blind verification checked four original submissions against the sealed pair. The historical checker recalculated the 100 recorded trials. These are checks of saved evidence.

The proposed Windows workflow targets Python 3.12. Hosted Actions and a first-time human walkthrough are still pending. I would ask a reader to explain what the two counter bytes prove and then try to verify the finding against a later reading. The exchange depends on the reader knowing which observation is current. It cannot authenticate a producer.
