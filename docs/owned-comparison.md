# Ghidra linked three of four instructions to the return expression

Ghidra recovered the arithmetic in `LabCodeProbe` but left the initial register copy out of the instruction links. An address in a comment let me check the missing instruction’s bytes in the listing.

On Windows, I used Codex to compare Insight’s [recorded listing](../examples/02-surge-handoff/Worked%20paper.md) with Ghidra 12.2. I checked the [lab DLL](../examples/02-surge-handoff/lab_module_v2.dll) against its recorded fingerprint. With automatic analysis disabled, the comparison read all nine bytes of `LabCodeProbe` without running the DLL.

```c
return (param_1 ^ 0x46) + 0x11;
```

| Relative address | What the listing shows | Linked to the return line |
| --- | --- | --- |
| 0x1010 | Copy the input into the working register | No |
| 0x1012 | Flip the bits selected by 0x46 | Yes |
| 0x1015 | Add 0x11 | Yes |
| 0x1018 | Return the result | Yes |

I counted only verified links from the return expression. This comparison covers one function on disk, and I have no execution trace for it.

## Repeat the comparison with the lab DLL

Follow the [Windows setup](../Insight-Windows/README.md), then open the lab DLL read-only. Select `LabCodeProbe` and choose **Decompile with Ghidra** to compare the highlighted addresses with the listing. The automated run called the same integration directly.
