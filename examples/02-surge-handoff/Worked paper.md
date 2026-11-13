# A nine-byte observation

Surge recorded the range LabCodeProbe at module-relative address 0x1010. Insight bound it to the selected DLL by SHA-256, `02c1d3df138b99ab71711d985d6ad11a78999a1a38f24774c8d01967563de329`. The file supplied the instructions below. The capture independently supplied the same nine bytes with read mask `111111111`.

| RVA | Exact bytes | Interpretation |
| --- | --- | --- |
| 0x1010 | 8B C1 | Copy the 32-bit input in ECX into EAX. |
| 0x1012 | 83 F0 46 | XOR EAX with 0x46. |
| 0x1015 | 83 C0 11 | Add 0x11 to EAX with 32-bit arithmetic. |
| 0x1018 | C3 | Return to the caller. |

From the instructions, an input of zero would produce 0x57. That is a prediction derived from the listing. The observation contains neither an input value nor a recorded return value.

**Reporting decision.** Cite the reviewed finding for this statement: “At the recorded sample time, the nine readable memory bytes at RVA 0x1010–0x1018 matched the corresponding bytes of the identified DLL.” Keep the arithmetic interpretation separately attributed to static analysis. Execution history and bytes outside this range remain unknown. In the exported HTML, follow the evidence citation and verify the finding revision, module fingerprint, and capture coverage.
