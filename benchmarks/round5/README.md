# Round 5 / Round 6 Verified Benchmark Summary (`schemaVersion: 5`)

This directory stores the compact, verified benchmark summary from the Round 6 non-trap (`kwemu_entry`) `MulDiv` CI run on `f4ah6o/winecute` (PR #16).

## Source Run & Artifact Provenance

- **Workflow Run**: [Run #91 (`51926083870`)](https://github.com/f4ah6o/winecute/actions/runs/51926083870) — **PASS (100%)**
- **Job**: [`chromium-execute-delivery-ab` (`160544271570`)](https://github.com/f4ah6o/winecute/actions/runs/51926083870/job/160544271570)
- **Artifact**: `chromium-execute-integrated-abcd-artifacts` (ID `17904576103`, 646,163 bytes, `schemaVersion: 5`)
- **Evaluated Commit**: `92f09b961eeb2db21297c2ab177b806ce20fbe50`
- **Browser**: `Google Chrome 158.0.8127.88`
- **Pinned Dependencies**:
  - `f4ah6o/win32.mbt`: `2f4ce53fb09857140927a894916f03593121e61c` (`win32_mbt.wasm` SHA-256 `e0af7944bcee1ffc4c02fb76ed7d129cb21cba186a234fea3c1f8921b2bc3b9b`)
  - `disjukr/execute` (read-only upstream source): `ec784aa5e7c993f341788901a544722d76882db2`
  - Patch tag: `win32-mbt-muldiv-v5` (`execute-win32-mbt-muldiv.patch` SHA-256 `d5968c3cac9f2769baf191ab2674689bac1f8c068014a7ce5b04ad783cbb80c0`)
- **Host Wine Oracles (`/usr/bin/wine`)**:
  - `42:100000:a` -> `0x84e77329` (`100,010` MulDiv calls)
  - `42:100000:b` -> `0xdb067b60` (`100,010` MulDiv calls)

## Key Verified Findings (`N = 100,000`, 90 Interleaved Trials, 5/5 PASS & VALID per Cell)

| Condition | Cache | Guest Median (ms) | Guest IQR (ms) | Wall Median (ms) | Other Assets excl. Pulmu (B) |
| --- | --- | ---: | ---: | ---: | ---: |
| `A0` (unmodified control) | cold | 295.08 | 46.57 | 704.10 | 14,978,415 |
| `A` (patched, hook disabled) | cold | 290.07 | 19.87 | 701.29 | 14,988,845 |
| `B` (winecute delivery) | cold | 278.38 | 9.64 | 709.33 | 13,964,296 |
| `C` (INT3 + JS trampoline) | cold | 355.68 | 10.97 | 808.27 | 14,994,362 |
| `D` (delivery + INT3 JS) | cold | 356.91 | 32.19 | 793.31 | 13,969,813 |
| `E` (INT3 + Wasm direct) | cold | 357.68 | 18.34 | 793.28 | 14,994,362 |
| `F` (delivery + INT3 Wasm direct) | cold | 344.32 | 4.12 | 804.19 | 13,969,813 |
| `G` (non-trap `kwemu_entry` + Wasm direct) | cold | 309.57 | 30.63 | 801.28 | 14,994,362 |
| `H` (delivery + non-trap `kwemu_entry`) | cold | 307.19 | 97.01 | 796.52 | 13,969,813 |
| `A0` (unmodified control) | warm | 275.20 | 19.65 | 666.54 | 0 |
| `A` (patched, hook disabled) | warm | 273.47 | 13.38 | 659.80 | 0 |
| `B` (winecute delivery) | warm | 287.99 | 6.89 | 669.84 | 0 |
| `C` (INT3 + JS trampoline) | warm | 289.45 | 6.77 | 658.85 | 0 |
| `D` (delivery + INT3 JS) | warm | 296.24 | 8.94 | 662.98 | 0 |
| `E` (INT3 + Wasm direct) | warm | 289.27 | 10.11 | 652.66 | 0 |
| `F` (delivery + INT3 Wasm direct) | warm | 283.22 | 5.07 | 659.52 | 0 |
| `G` (non-trap `kwemu_entry` + Wasm direct) | warm | **224.19** | 14.90 | **650.36** | 0 |
| `H` (delivery + non-trap `kwemu_entry`) | warm | **256.70** | 37.18 | 671.38 | 0 |

## Interleaved Warm N-Sweep (`N = 0..500,000`, 5/5 PASS & VALID per Point)

| Condition | `N = 0` Guest (ms) | `N = 100k` Guest (ms) | `N = 500k` Guest (ms) | `N = 500k` IQR (ms) | `N = 500k` Wall (ms) | `N = 500k` Marginal `ns/call` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `A` (Wine native x86_64) | 189.97 | 277.58 | 420.88 | 66.53 | 855.75 | 461.82 |
| `C` (INT3 + JS trampoline) | 189.65 | 299.73 | 520.41 | 21.37 | 891.78 | 661.53 |
| `E` (INT3 + Wasm direct) | 192.08 | 293.35 | 498.14 | 23.72 | 880.51 | 612.13 |
| `G` (non-trap `kwemu_entry`) | 188.98 | 224.55 | **269.26** | **2.91** | **671.20** | **160.56** |

## Scope & Interpretation Notes

- All 17 negative tests passed (`17/17 PASS`), including mode-independent INT3 observer verification (`observerArmed: true`, `targetInt3Observed: 100010` on trap positive controls vs `targetInt3Observed: 0` with `unrelatedInt3Observed > 0` on non-trap `G/H`), `kwemuEntryFallbacks: 0`, and intact 8-byte `MulDiv` guest prologue (`554889e5b8ffffff`) across `before`, `afterBind`, and `afterRun`.
- **Delivery-only transfer reduction**: Cold `A->B`, `C->D`, `E->F`, `G->H` all save exactly `-1,024,549 B` (`otherAssetsExclPulmuBytes`); MoonBit Wasm replacement adds `+5,517 B` (`/win32_capabilities.json` `3,574 B` + `/win32_mbt.wasm` `1,943 B`).
- **Measured trade-offs**: In warm execution, `G` beats `A` (`-45.63 ms` guest, `-11.61 ms` wall at `N=100k`; `-151.62 ms` guest and `-184.55 ms` wall at `N=500k`) and beats `E` (`-68.41 ms` guest at `N=100k`). In cold `N=100k`, `G/H` still incur higher total wall-clock than `A/B` (`A->G +59.98 ms`, `B->H +91.50 ms`), and `H` exhibits higher variance (cold guest IQR `97.01 ms`, warm wall `B->H +7.01 ms`).
- **Scope boundary**: Comparing `E/F` vs `G/H` measures the combined effect of non-trap `kwemu_entry` dispatch plus eliminating guest INT3 trap handling/patching, not INT3 trapping in isolation.
