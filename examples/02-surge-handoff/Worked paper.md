# The nine LabCodeProbe bytes matched the reference DLL

At the recorded sample time, all nine readable memory bytes at RVA `0x1010–0x1018` matched the corresponding bytes in the lab DLL. Surge recorded the range with read mask `111111111`. Insight identified the DLL by SHA-256 `02c1d3df138b99ab71711d985d6ad11a78999a1a38f24774c8d01967563de329`.

| RVA | Exact bytes | Interpretation |
| --- | --- | --- |
| 0x1010 | 8B C1 | Copy the 32-bit input in ECX into EAX. |
| 0x1012 | 83 F0 46 | XOR EAX with 0x46. |
| 0x1015 | 83 C0 11 | Add 0x11 to EAX with 32-bit arithmetic. |
| 0x1018 | C3 | Return to the caller. |

From these instructions I’d expect an input of zero to produce `0x57`. Because the capture contains no input or return value, I can’t tell whether the function ran. The bytes outside this range are also unknown.

Cite the reviewed finding for the nine-byte match. Attribute the arithmetic prediction to the listing. In the exported HTML, follow the evidence citation to the correct finding revision and check its module fingerprint and coverage.
