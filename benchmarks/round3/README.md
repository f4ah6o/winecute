# Round 3 Integrated Chromium A/B/C/D Benchmark

- **CI Run**: https://github.com/f4ah6o/winecute/actions/runs/51862530101
- **Raw Per-Trial Artifact (`browser_eval_report.json`, 947 KB)**: https://github.com/f4ah6o/winecute/actions/runs/51862530101/artifacts/17878279856
- **Pinned `disjukr/execute`**: `ec784aa5e7c993f341788901a544722d76882db2` + `patches/execute-win32-mbt-muldiv.patch` (`win32-mbt-muldiv-v1`)
- **Pinned `f4ah6o/win32.mbt`**: `2f4ce53fb09857140927a894916f03593121e61c`
- **Schedule**: 4 conditions (A/B/C/D) × (5 cold + 5 warm) = **40 interleaved trials** + 4 verified warmups + **10 negative tests** (`allPassed: true`, `integratedPassEligible: true`).
- **Host Wine9 Oracle (`probe.exe`, `42:100000:a`)**: `CHECKSUM=0x672ca679` (exit 0, 100,000 calls).

## Summary Table (Median [IQR])

| Condition | Cache | Pass | Server Body Bytes | Cached Reqs | Delivery Prep (ms) | First Response (ms) | Guest Duration (ms) | Wall Clock (ms) | Fixture Wasm `MulDiv` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A: upstream Execute standard | cold | 5/5 | 15,904,811 [0] | 0 | 136.66 [30.98] | 387.58 [24.12] | 355.24 [3.79] | 953.08 [95.81] | 0 |
| B: winecute delivery | cold | 5/5 | 14,880,260 [0] (-6.44%) | 0 | 133.70 [11.39] | 371.18 [8.27] | 341.79 [34.70] | 1,060.00 [196.52] | 0 |
| C: upstream Execute + `win32.mbt` | cold | 5/5 | 15,910,418 [0] (+0.04%) | 0 | 136.71 [24.75] | 365.75 [35.02] | 448.21 [28.01] | 984.69 [69.94] | 100,000 |
| D: winecute delivery + `win32.mbt` | cold | 5/5 | 13,957,922 [927,954] (-12.24%) | 0 | 134.62 [5.90] | 362.83 [10.25] | 463.12 [30.45] | 1,016.07 [28.56] | 100,000 |
| A: upstream Execute standard | warm | 5/5 | 473 [0] | 60 | 115.97 [8.58] | 331.80 [9.87] | 345.48 [16.38] | 868.36 [9.74] | 0 |
| B: winecute delivery | warm | 5/5 | 471 [0] | 55 | 110.40 [24.17] | 338.81 [31.28] | 335.53 [23.53] | 876.12 [195.48] | 0 |
| C: upstream Execute + `win32.mbt` | warm | 5/5 | 563 [0] | 62 | 111.41 [3.93] | 338.72 [15.75] | 381.50 [12.94] | 942.24 [69.99] | 100,000 |
| D: winecute delivery + `win32.mbt` | warm | 5/5 | 570 [0] | 57 | 123.14 [3.94] | 344.57 [11.65] | 410.17 [95.51] | 962.95 [80.48] | 100,000 |

## Independent Verdicts
1. **ブラウザ起動**: **成立（PASS）**
2. **実配信**: **成立（PASS）**（配信・分岐負例 6/6 PASS）
3. **API 実置換**: **成立（PASS）**（実ゲスト起点 `MulDiv` 100,000/100,000 回委譲・Section 5 負例 4/4 PASS）
4. **転送削減**: **成立（PASS、Cold 時）**（B: `-6.44%` / `-1,024,551 B`、D: `-12.24%` / `-1,946,889 B`）
5. **高速化**: **不成立**（`INT3` ブレークポイント→JS→Wasm 境界越えにより C/D の `guestDurationMs` は A 比で Cold +26.2%〜+30.4%・Warm +10.4%〜+18.7% 悪化、総壁時計も A 比短縮なし）
