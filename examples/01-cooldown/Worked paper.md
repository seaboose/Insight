# Both cooldown builds allow a dash at the deadline

With an eight-second deadline both routines return 0 at 7.75 seconds and 1 at 8.00 and 8.25 seconds. This result covers the finite inputs in the exercise.

The caller passes equal values in both builds at `main +0x57` and `+0x5A` (`0F 28 CE`, `0F 28 C6`). The listing resolves the call at `+0x5D` (`E8 00 00 00 00`) to `ready`. These bytes come from relocatable objects. At `+0x62` the caller tests AL (`84 C0`) and jumps to failure at `+0x64` if AL is zero (`74 48`).

The plain routine uses eight bytes. At `+0x00`, `66 0F 2F C8` compares the deadline against the current time. The next instruction (`0F 96 C0` at `+0x04`) sets AL when the deadline is below or equal to the current time. The final byte (`C3` at `+0x07`) returns.

In the encoded routine, equality leaves `C3` in place because the move at `+0x0E` requires a strictly later deadline.

```text
+00  66 0F 2F C8       compare deadline with now
+04  B8 C3 00 00 00    EAX = C3
+09  B9 5A 00 00 00    ECX = 5A
+0E  0F 47 C1          copy ECX to EAX if deadline is above now
+11  88 44 24 08       store AL on the stack
+15  0F B6 44 24 08    read that byte back
+1A  3C C3             compare AL with C3
+1C  0F 94 C0          set AL if equal
+1F  C3                return
```

### Blind comparison on the published objects

All four local Qwen3 8B answers chose `now <= deadline`. Because that rule agrees with the compiled rule only at equality, each answer passed three cases and missed the other six.

| Comparison | Correct decisions | Missed cases |
| --- | ---: | --- |
| Model answer `now <= deadline` | 3/9 | Before and after the deadline |
| Strict comparison `now > deadline` | 6/9 | At the deadline |
| Compiled rule `now >= deadline` | 9/9 | None on these finite inputs |

The paired rerun used the same anonymous packet IDs and disassembly under the original settings. Each build received an initial request and one revision. The stateless requests saw only their own packet, with the initial answer and public feedback added for the revision. Rebuilding the objects changed the file fingerprints while preserving the instruction bytes. The sealed report identifies the rebuilt files.

An earlier randomized run stopped after the first request for the plain build. The model abstained while supplying a comparison and citation, so the validator rejected the reply. I kept the event privately, with no score or retry.
