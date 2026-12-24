# Insight for Windows

The bundled cooldown exercise runs offline with Python 3.12 or later and Tk on Windows x64. You can compare both saved listings without installing a compiler or Ghidra. Insight stores your notes and cases in your Windows profile.

## Open the cooldown example

Extract this folder and double-click **Launch Insight.pyw**. Choose **File → Explore example · plain**. The [cooldown exercise](../examples/01-cooldown/Field%20guide.md) shows which instructions to compare with the encoded build.

For a standalone file comparison, run `python -B -m insight observe --help` from this folder. The [counter exercise](../examples/02-offline/README.md) provides both inputs. The command reads local files without adding a desktop case.

## Open another DLL

Insight reads x64 DLLs as data. Opening another DLL requires [Microsoft Visual C++ x64 build tools](https://visualstudio.microsoft.com/downloads/). For decompilation, install [Ghidra 12.2](https://github.com/NationalSecurityAgency/ghidra/releases) and [JDK 25](https://adoptium.net/temurin/releases/?version=25). Insight looks under `%LOCALAPPDATA%\Insight\runtime` or uses `GHIDRA_INSTALL_DIR` and `JAVA_HOME`. Set those variables to the extracted Ghidra and JDK folders respectively. [Python for Windows](https://www.python.org/downloads/windows/)

Choose **Open DLL…**. Press **F5** in a routine to decompile it, then select an underlined global to open its references. Use **Read** or **Write** for direct references and **Calls** for incoming calls to imports. Opening a row shows the instruction and its bytes. **Return to** restores your place.

## Arrange the workspace

Choose a layout under **Workspace**.

| Layout | What it shows |
| --- | --- |
| Investigation | The main instruction review workspace |
| Triage | Strings and imports beside the original bytes |
| Deep decompilation | The listing beside pseudocode, with Struct Layout when space permits |
| Graph | The current block and the selected instruction’s bytes |

**Stack vertically** and **Side by side** change the split. **Swap pane order** reverses it. Use **Dock and detach** to move a pane into its own window. Closing the window docks it again.

Choose **Save current layout…** to add your arrangement to **Saved layouts**. Reopening Insight restores the last workspace along with the build’s cursor position and selected note revision.

Under **Workspace → Keyboard and text size…**, you can set type sizes and the code typeface independently. The shortcut profiles are Insight, Ghidra, IDA Pro, Binary Ninja and Vim. This guide uses the Insight defaults. Hover over the **Iris** in the listing to identify marked instructions. The **Entropy overlay** shows how the byte distribution changes across the file.

## Read a stack layout

Select an underlined local variable in pseudocode, or press **Alt+L** followed by **Enter**. **Stack Frame** shows the variable’s size and offset from RSP at routine entry. The **Read** and **Write** filters narrow the verified accesses. **All** includes address calculations. Select an access to inspect its bytes. **Return to** restores the instruction and variable.

For the output passed to **QueryPerformanceCounter**, choose **Open LARGE_INTEGER layout**. LowPart and HighPart together occupy the same eight bytes as QuadPart. Select a field and then a read to inspect the instruction bytes. **Return to** takes you back to that field and row.

For another local, select its slot and choose **View layout**. To split a slot or group several locals, choose **Define range…**. Enter the signed offset from entry RSP and the size, then choose **Open range**. Insight proposes fields from observed accesses and leaves gaps for unassigned bytes. **Edit layout…** lets you change field names and types, adjust offsets and sizes, or describe overlapping fields.

**Save layout** associates your interpretation with this build, routine and stack location. **Revisions…** previews or restores earlier versions, even after reopening the case. **Use recovered layout** returns to the original interpretation.

## Compare two builds

Choose **Compare builds…** and supply two x64 DLLs, or compare an open snapshot with a second file. Filter to **Changed** and select a function. Choosing an instruction or pseudocode line highlights the verified bytes in both builds. **Build details…** identifies the files. **Return to investigation** restores the original workspace. The comparison leaves both files unchanged.

Open **Graph** beside the listing to inspect the routine’s basic blocks. Follow a branch to its instruction bytes and use **Alt+Left** to return. The graph marks incomplete ranges and unresolved destinations.

In a comparison, select a basic block to see how its instructions correspond to the pseudocode in each build. Selecting a changed immediate value shows both encodings. **Whole function** restores the full listing. For an unmatched private function, **Find private matches…** searches a limited set of routines in the other build. A candidate still needs review before you can treat it as the same function.

## Find an instruction or string

Use **Ctrl+K** or **Find / Go to…** to search by instruction address, function, file-backed string or command. The palette’s exact-text search scans every file-backed section even if the initial index covers only part of a large DLL. Each substring match includes its address and byte range.

The **Visited** trail returns to earlier instructions in this build. **Inspector** lists the selected routine’s incoming and outgoing calls. Open a caller reference to inspect its assembly and bytes. The XREF matrix groups results by caller on request.

## Save notes and review earlier changes

Write a hypothesis in **Analyst notes**. Choose **Preview** to follow an address such as `@0x181A` in a DLL or `@+0x64` in the packaged routine. **Save note** creates a revision. Approval is required for export.

Open **Investigation → Function triage…** to record or filter routine status and confidence. Press **L** to rename the selected symbol or **T** to record a type. These labels apply to the current build and preserve the original instruction mappings.

| Target | How to focus it |
| --- | --- |
| Current function | Select it in the listing |
| Global in pseudocode | **Alt+G** |
| Stack local in pseudocode | **Alt+L** |
| Verified function in pseudocode | **Alt+F**. Press **Enter** to open it and **Return to** to restore the original instruction and symbol. |

**Investigation → Analysis history…** lets you undo or redo symbol and triage edits after reopening Insight. **Restore after selected** restores the state immediately after an edit. Editing from an earlier point starts a new forward history. Notes keep separate revision and approval records.

## Inspect bytes and runtime evidence

### Preview a byte transform

**Tools → Transform bytes…** works on selected hex bytes or an instruction. Available operations include XOR, Base64 decoding, hex conversion, zlib and bit shifts. **Patch proposal** highlights replacements against the source identified by its SHA-256. Preview input is limited to 16 KiB and expanded output to 64 KiB. **Clear preview** discards the result. The DLL remains read-only.

### Inspect a single process snapshot

**Tools → Live observations…** reads one Windows snapshot. Enter the PID of an authorized running x64 process and choose **Capture once**. Select a thread to compare its timestamped registers and observed bytes with the open DLL. **Show matching instruction** opens a verified match. Captures time out after eight seconds. **Disconnect** clears the sample. Use your external debugger for breakpoints and execution controls.

### Review a read-only query before running it

**Tools → Evidence scripts…** accepts six read-only Insight query commands. Type `instructions(cursor, 3)` or open a local file as text. Choose **Review**, check the source and current investigation, then select **Run reviewed script**. Limits per run are 8 KiB of source, 64 commands, two seconds and 32 KiB of output. Insight never runs the file as Python or shell commands.

## Share a reviewed finding

Choose **Investigation → Record prediction…** in a new note to preserve your first reading. After inspecting the routine, save your interpretation as a new revision. Use **Investigation → Review finding…** to check the cited bytes and revision history. Review the tests and limitations before approving the revision.

Export Markdown for a colleague or JSON for software that reads desktop findings. Both formats identify the same finding ID and revision. The [historical handoff](../examples/02-surge-handoff/Field%20guide.md) identifies the receiver used in the preview.

To cite an older capture, choose **File → Open Surge observation…** and select the collector file. Verify the corresponding x64 DLL’s fingerprint before opening the case. The view shows the file and memory bytes on separate lines. Pin a draft to a covered instruction, save it and choose **Cite in saved draft** before approval.

**Investigation → Blind trials…** opens frozen anonymous packets and replays sealed results offline. **Example replay results** shows synthetic controls separately.
