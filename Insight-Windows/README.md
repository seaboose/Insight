# Insight for Windows

Start with the bundled cooldown exercise on Windows x64. You’ll need [Python for Windows](https://www.python.org/downloads/windows/) 3.12 or later with Tk, but the two saved listings work offline without a compiler or Ghidra. Insight stores notes and cases in your Windows profile.

## Open the cooldown example

Extract this folder and double-click **Launch Insight.pyw**. Choose **File → Explore example · plain**. The [cooldown exercise](../examples/01-cooldown/Field%20guide.md) shows which instructions to compare with the encoded build.

For a standalone file comparison, run `python -B -m insight observe --help` from this folder. The [counter exercise](../examples/02-offline/README.md) provides both inputs. The command reads local files without adding a desktop case.

## Open another DLL

Insight reads x64 DLLs as data. To open an unbundled DLL, install the [Microsoft Visual C++ x64 build tools](https://visualstudio.microsoft.com/downloads/). For decompilation, Insight also needs [Ghidra 12.2](https://github.com/NationalSecurityAgency/ghidra/releases) and [JDK 25](https://adoptium.net/temurin/releases/?version=25). If you extract them outside `%LOCALAPPDATA%\Insight\runtime`, point `GHIDRA_INSTALL_DIR` at the Ghidra folder and `JAVA_HOME` at the JDK folder.

Choose **Open DLL…**, then press **F5** in a routine to decompile it. When you select an underlined global, **Read** and **Write** filter the direct references, while **Calls** shows incoming calls to imports. Open a row to check the instruction and its bytes. **Return to** restores your place.

## Arrange the workspace

Choose a layout under **Workspace**.

| Layout | What it shows |
| --- | --- |
| Investigation | The main instruction review workspace |
| Triage | Strings and imports beside the original bytes |
| Deep decompilation | The listing beside pseudocode, with Struct Layout when space permits |
| Graph | The current block and the selected instruction’s bytes |

Choose **Stack vertically** or **Side by side** to change the split, then **Swap pane order** to reverse it. **Dock and detach** moves a pane into its own window until you close that window.

Choose **Save current layout…** to add your arrangement to **Saved layouts**. Reopening Insight restores the last workspace along with the build’s cursor position and selected note revision.

This guide uses the Insight shortcuts. Under **Workspace → Keyboard and text size…**, choose the Insight, Ghidra, IDA Pro, Binary Ninja or Vim profile. You can also set the type sizes and code typeface independently.

Hover over the **Iris** in the listing to identify marked instructions. The **Entropy overlay** shows how the byte distribution changes across the file.

## Read a stack layout

Select an underlined local variable in pseudocode or press **Alt+L** followed by **Enter**. In **Stack Frame**, check the variable’s size and offset from RSP at routine entry.

To inspect the bytes behind a verified access, filter by **Read** or **Write** and select the access. Choose **All** if you also need address calculations. **Return to** restores the original instruction and variable.

For the output passed to **QueryPerformanceCounter**, choose **Open LARGE_INTEGER layout**. LowPart and HighPart together occupy the same eight bytes as QuadPart. To check which instruction read a field, select the field and then a read. **Return to** restores that field and row.

For another local, select its slot and choose **View layout**. To split a slot or group several locals, choose **Define range…**. Enter the signed offset from entry RSP and the size, then choose **Open range**. Insight proposes fields from observed accesses and leaves gaps for unassigned bytes. **Edit layout…** lets you change field names and types, adjust offsets and sizes, or describe overlapping fields.

**Save layout** associates your interpretation with this build, routine and stack location. **Revisions…** previews or restores earlier versions, even after reopening the case. **Use recovered layout** returns to the original interpretation.

## Compare two builds

Choose **Compare builds…** and supply two x64 DLLs, or compare an open snapshot with a second file. To confirm which files you’re comparing, open **Build details…**. Neither file changes.

Filter to **Changed** and select a function. When you choose an instruction or pseudocode line, Insight highlights the verified bytes in both builds. Choose **Return to investigation** to restore your workspace.

Open **Graph** beside the listing to inspect the routine’s basic blocks. Follow a branch to its instruction bytes and use **Alt+Left** to return. The graph marks incomplete ranges and unresolved destinations.

In a comparison, select a basic block to see how its instructions correspond to the pseudocode in each build. Selecting a changed immediate value shows both encodings. **Whole function** restores the full listing. For an unmatched private function, **Find private matches…** searches a limited set of routines in the other build. A candidate still needs review before you can treat it as the same function.

## Find an instruction or string

Use **Ctrl+K** or **Find / Go to…** to search by instruction address, function, file-backed string or command. The palette’s exact-text search scans every file-backed section even if the initial index covers only part of a large DLL. Each substring match includes its address and byte range.

Use **Visited** to return to an earlier instruction in this build. In **Inspector**, check the routine’s incoming and outgoing calls or open a caller reference to inspect its assembly and bytes. To group references, choose **Group by caller** in **XREF matrix…**.

## Save notes and review earlier changes

Write a hypothesis in **Analyst notes**, then choose **Preview** to follow an address such as `@0x181A` in a DLL or `@+0x64` in the packaged routine. **Save note** creates a revision that you must approve before export.

Open **Investigation → Function triage…** to record or filter routine status and confidence. Press **L** to rename the selected symbol or **T** to record a type. These labels apply to the current build and preserve the original instruction mappings.

| Target | How to focus it |
| --- | --- |
| Current function | Select it in the listing |
| Global in pseudocode | **Alt+G** |
| Stack local in pseudocode | **Alt+L** |
| Verified function in pseudocode | **Alt+F**. Press **Enter** to open the function. **Return to** restores the original instruction and symbol. |

Use **Investigation → Analysis history…** to undo or redo symbol and triage edits, even after reopening Insight. Choose **Restore after selected** to return to the state just after an edit. If you edit from there, Insight starts a new forward history. Notes keep their own revisions and approvals.

## Inspect bytes and runtime evidence

### Preview a byte transform

Select hex bytes or an instruction and open **Tools → Transform bytes…** to preview XOR, Base64 decoding, hex conversion, zlib or bit shifts. The preview accepts up to 16 KiB of input and limits expanded output to 64 KiB.

Use **Patch proposal** to compare replacements with the source identified by its SHA-256. **Clear preview** discards the result without changing the read-only DLL.

### Inspect a single process snapshot

In **Tools → Live observations…**, enter the PID of an authorized running x64 process and choose **Capture once**. The snapshot request times out after eight seconds.

Select a thread to compare its timestamped registers and observed bytes with the open DLL. When Insight verifies a match, **Show matching instruction** opens it. Choose **Disconnect** to clear the sample. Breakpoints and execution controls stay in your external debugger.

### Review a read-only query before running it

**Tools → Evidence scripts…** accepts six read-only Insight query commands. Type `instructions(cursor, 3)` or open a local file as text. Before you select **Run reviewed script**, choose **Review** and check the source and current investigation. Each run allows up to 8 KiB of source, 64 commands, two seconds and 32 KiB of output. Insight never runs the file as Python or shell commands.

## Share a reviewed finding

Choose **Investigation → Record prediction…** in a new note to preserve your first reading. After you inspect the routine, save your interpretation as a new revision. Open **Investigation → Review finding…** to check the cited bytes and revision history, then review the tests and limitations before approval.

Export Markdown for a colleague or JSON for software that reads desktop findings. Both formats identify the same finding ID and revision. The [historical handoff](../examples/02-surge-handoff/Field%20guide.md) identifies the receiver used in the preview.

To cite an older capture, choose **File → Open Surge observation…** and select the collector file. Verify the corresponding x64 DLL’s fingerprint before opening the case. The view shows the file and memory bytes on separate lines. Pin a draft to a covered instruction, save it and choose **Cite in saved draft** before approval.

**Investigation → Blind trials…** opens frozen anonymous packets and replays sealed results offline. **Example replay results** shows synthetic controls separately.
