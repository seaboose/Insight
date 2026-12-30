# Verify the original nine-byte Surge capture in Insight

You can check the saved observation in Insight without installing Surge. For the steps below, use Windows x64 with Python, Tk and the Microsoft x64 build tools.

1. Choose **File → Open Surge observation…** and select `observation.jsonl`.
2. Select the first `LabCodeProbe` record. Choose **Verify DLL…** and select `lab_module_v2.dll`.
3. Open the verified case. Expect nine matching bytes at RVA `0x1010`. The [worked example](Worked%20paper.md) distinguishes this single sample from predictions about the function.

## The original report required Surge 0.4.5-acceptance.1

The special receiver bundled with **Insight 0.1.0-preview.1** offered preview and attachment commands missing from standard Surge 0.4.5 and the 0.4.6 candidate. To reproduce the original exchange, use a separate copy of the [published preview](https://github.com/seaboose/Insight/releases/tag/v0.1.0-preview.1) with the [original instructions](https://github.com/seaboose/Insight/blob/v0.1.0-preview.1/examples/02-surge-handoff/Field%20guide.md). That setup downloads a runtime. Keep its profile and exports separate.

I retained [the sample license](Surge-MIT.txt). The lab DLL uses the Microsoft C++ static runtime. The original package includes the [component notices](https://github.com/seaboose/Insight/blob/f630f43052af1b56f012ef3dacd5efec23e8c23c/Surge/THIRD-PARTY-NOTICES.txt) and [component licenses](https://github.com/seaboose/Insight/tree/f630f43052af1b56f012ef3dacd5efec23e8c23c/Surge/licenses).
