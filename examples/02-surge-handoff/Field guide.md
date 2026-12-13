# How can I check the original nine-byte observation?

I kept the original observation and its matching lab DLL here. I can check this evidence in Insight alone. On Windows x64 with Python, Tk and the Microsoft x64 build tools, I open **File → Open Surge observation…** and choose `observation.jsonl`. I select the initial LabCodeProbe record, choose **Verify DLL…** and select `lab_module_v2.dll`. I open the verified case and check for 9/9 bytes at RVA 0x1010. This observation covers one range at the recorded time. [Original worked paper](Worked%20paper.md)

## Which version made the old report?

I used the special **0.4.5-acceptance.1** receiver packaged with **Insight 0.1.0-preview.1**. Its preview and attachment commands are absent from standard Surge 0.4.5 and the narrow 0.4.6 candidate. For the original end-to-end exercise I use a separate copy of the [published preview](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1) with the [original instructions](https://github.com/seaboose/Insight/blob/v0.1.0-preview.1/examples/02-surge-handoff/Field%20guide.md). That setup downloads a runtime. I keep its profile and exports separate.

I retained [the sample license](Surge-MIT.txt). The lab DLL uses the Microsoft C++ static runtime. The original package includes the [component notices](https://github.com/seaboose/Insight/blob/f630f43052af1b56f012ef3dacd5efec23e8c23c/Surge/THIRD-PARTY-NOTICES.txt) and [component licenses](https://github.com/seaboose/Insight/tree/f630f43052af1b56f012ef3dacd5efec23e8c23c/Surge/licenses).
