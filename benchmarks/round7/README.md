# Gemini Neon Round 7 — 初回起動の分解・改善と非トラップ経路の再現性

本ディレクトリは `f4ah6o/winecute` Round 7（PR #17, PR #18, PR #19）の CI 実測記録をまとめたものです。各実行（Run ID / commit SHA / Artifact ID）は厳密に分離して記録しており、異なる Run 間の数値を混同しません。

## 1. 固定依存・実行環境と対象範囲

- **固定依存**:
  - `f4ah6o/win32.mbt`: `2f4ce53fb09857140927a894916f03593121e61c`（`win32-mbt.lock.json`、変更なし）
  - `disjukr/execute`: `ec784aa5e7c993f341788901a544722d76882db2`（読み取り専用、差分は `patches/execute-win32-mbt-muldiv.patch` v6 で管理）
  - Chrome: `Google Chrome 158.0.8127.88`（GitHub Actions Linux runner）
- **実行方式の区別**:
  - 条件 `G/H/I/J` は `kwemu` 実行ループ入口判定（`kwemu_entry`）で MoonBit Wasm を呼ぶ方式であり、Pulmu 生成ブロック内部の直接インライン呼出とは明確に区別します。
- **適用範囲の制約**:
  - `probe.exe` および第二 fixture `geom.exe` の実測値はそれぞれの固定入力マイクロベンチマークに限定され、ゲーム全般や他の Win32 API 群への性能外挿は行いません。

## 2. PR ごとの CI 実測トレース（Run 分離表）

| PR | 役割 | マージ先 / 対象 commit SHA | CI Run | Artifact ID | 判定 |
| --- | --- | --- | --- | --- | --- |
| Round 6 参考 | 比較起点（別測定） | `92f09b961eeb2db21297c2ab177b806ce20fbe50` | Run #91 (`51926083870`) | — | 参考記録（混同禁止） |
| PR #17 (PR A) | 順序均衡化・対応差統計・再集計 CLI (`schemaVersion: 6`) | `54b1131dd36e619a1951d4247920bfc0afd044fa` (`main`) | PR Run #95 (`51940476000`) / `main` Run #96 (`51941331503`) | `17909358173` | **PASS** |
| PR #18 (PR B) | cold 起動時間分解（時計分離）＋候補 `I/J` 検証 | `d183cd68902b527cc5684165f6921a9297db9e72` (`main`) | PR Run #98 (`51942579475`) / `main` Run #99 (`51943705874`) | `17910213077` | **PASS** |
| PR #19 (PR C) | `kwemu` 登録 PC 寿命・プロローグ失効 (v6)＋第二 fixture `geom.exe` | `f634872d7e82d7de0e735a991a864621c6e5486e`（修正後 `ad394e47fca5ac7666a6d31af4a53f8523260f2d`） | PR Run #100 (`51945080709`) | `17912301494` | **PASS** |

## 3. PR B（Run #98 / Artifact `17910213077`）— `probe.exe` N=100k cold 起動分解と `I/J` 比較

- **条件数・試行数**: `A0, A, B, C, D, E, F, G, H, I, J`（11 条件 × cold/warm 各 10 試行 = 220 試行、順序均衡化）、19/19 負例テスト PASS、均衡化 `N`-sweep 診断 PASS。
- **cold 中央値（ms, n=10）**:

| 条件 | wall (ms) | guest (ms) | firstResponse (ms) | deliveryPrep (ms) |
| --- | ---: | ---: | ---: | ---: |
| A0 (unmodified control) | 729.70 | 299.66 | 294.74 | 101.48 |
| A (full, replacement OFF) | 737.43 | 292.31 | 291.30 | 99.77 |
| B (specialized, replacement OFF) | 721.06 | 296.97 | 304.17 | 112.04 |
| C (full, INT3+JS) | 827.67 | 362.46 | 297.95 | 109.78 |
| D (spec, INT3+JS) | 827.09 | 343.85 | 315.77 | 121.96 |
| E (full, INT3+Wasm) | 836.57 | 344.84 | 307.66 | 109.11 |
| F (spec, INT3+Wasm) | 819.35 | 345.07 | 314.40 | 112.44 |
| G (full, `kwemu_entry`) | 731.81 | 279.91 | 298.54 | 106.38 |
| H (spec, `kwemu_entry`) | 718.47 | 279.80 | 317.29 | 115.66 |
| I (full, `kwemu_entry` + `startupOpt`) | 713.54 | 278.87 | 298.26 | 101.01 |
| J (spec, `kwemu_entry` + `startupOpt`) | 730.48 | 292.02 | 303.00 | 107.29 |

- **warm 中央値（ms, n=10）**:
  - A: wall 698.57 / guest 275.21 | B: wall 696.66 / guest 270.37 | G: wall 693.49 / guest 258.06 | H: wall 704.68 / guest 230.92 | I: wall 689.27 / guest 233.77 | J: wall 684.44 / guest 230.17
- **同一ラウンド対応差（cold, n=10, 10/10 有効対 `VALID`）**:
  - `A -> G`: wall `-4.17 ms` (IQR 145.39), guest `+1.92 ms` (IQR 46.21), firstResponse `+3.71 ms`
  - `B -> H`: wall `-5.40 ms` (IQR 79.75), guest `-14.36 ms` (IQR 23.04), firstResponse `+6.41 ms`
  - `G -> I`: wall `-2.47 ms` (IQR 103.74), guest `-13.07 ms` (IQR 43.17), firstResponse `-6.58 ms`, deliveryPrep `-0.04 ms`
  - `H -> J`: wall `-5.46 ms` (IQR 34.54), guest `+16.64 ms` (IQR 29.91), firstResponse `-5.06 ms`, deliveryPrep `-7.91 ms`
  - `A -> I`: wall `-15.87 ms` (IQR 71.98), guest `-10.69 ms` (IQR 29.34), firstResponse `+2.49 ms`
  - `B -> J`: wall `-13.63 ms` (IQR 88.62), guest `+3.34 ms` (IQR 18.65), firstResponse `-13.79 ms`
  - `E -> G`: wall `-107.88 ms`, guest `-60.42 ms` / `F -> H`: wall `-97.64 ms`, guest `-71.48 ms`
- **時計分離による cold 起動分解**:
  - Node 時計（`perf_hooks`）: `chromeSpawnedMs` ~5.8–6.0 ms, `devToolsReadyMs` ~106–108 ms, `cdpConnectedMs` ~167–174 ms, `cdpSetupDoneMs` ~223–239 ms, `navigateSentMs` ~248–265 ms, `workerAttachCount`: 4（`workerAttachSetupMaxMs`: G 15.76 / H 14.54 → I 15.33 / J 8.17 ms）。`networkSettleWaitMs` (~402–404 ms) は wall 外。
  - Browser 時計（`performance.now()`）: `assetsFetchAndVerifyMs` ~88–100 ms（`processWasmFetchVerifyMs` 35–52 ms, `win32CapFetchAndValidateMs` ~87–94 ms, `win32WasmFetchVerifyCompileMs` ~2.8–3.3 ms seq / ~89–96 ms parallel span）, `startupToFirstResponseMs` ~189–201 ms。
- **Section 4.4 に基づく正直な判定**:
  - `G -> I`（`-2.47 ms`）・`H -> J`（`-5.46 ms`）の cold wall 改善幅は cold IQR（`34.5–103.7 ms`）に対して小さく不安定であり、確実な cold 高速化は主張しません。そのため `enableStartupOpt` は opt-in（`default: false`）のまま保持しています。

## 4. PR C（Run #100 / Artifact `17912301494`）— 第二 PE fixture `geom.exe` 実測結果

`fixtures/geom/geom.c` は 2D アフィン座標変換・条件付きビューポート矩形クリップ（動的 `MULDIV_CALLS`）・64 エントリ `GeomNode` リングバッファへのメモリアクセス・直接呼出および `GetProcAddress` 経由の間接呼出を混在させた自作 Win64 PE です。ホスト Wine 参照値（`GEOM_SUMMARY` 全フィールド + `MULDIV_CALLS` + `CHECKSUM`）と完全照合しました。

### 4.1 プリセット `low`（`seed=1337, entities=1500, branch=a`, Wine 参照: `checksum=0x2d5aa01e`, `muldivCalls=3552` = direct `3177` + indirect `375`, `visible=587, clipped=176`）

| 比較対（n=5, 5/5 有効対 `VALID`） | 状態 | wall 対応差 (ms) | wall IQR (ms) | guest 対応差 (ms) | guest IQR (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| `A -> G` | cold | +74.46 | 186.15 | -20.33 | 23.22 |
| `B -> H` | cold | +27.24 | 65.74 | -21.47 | 14.33 |
| `A -> I` | cold | -31.91 | 42.26 | -26.91 | 20.54 |
| `B -> J` | cold | -75.98 | 52.43 | -25.22 | 20.83 |
| `A -> G` | warm | -75.21 | 91.16 | -26.91 | 5.89 |
| `B -> H` | warm | -89.27 | 86.16 | -24.08 | 23.97 |
| `A -> I` | warm | -40.38 | 87.50 | -31.99 | 8.52 |
| `B -> J` | warm | -94.94 | 15.30 | -28.91 | 19.95 |

### 4.2 プリセット `high`（`seed=1337, entities=20000, branch=b`, Wine 参照: `checksum=0xbcbc7402`, `muldivCalls=76030` = direct `49160` + indirect `26870`, `visible=6872, clipped=2289`）

| 比較対（n=5, 5/5 有効対 `VALID`） | 状態 | wall 対応差 (ms) | wall IQR (ms) | guest 対応差 (ms) | guest IQR (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| `A -> G` | cold | -74.29 | 115.78 | -39.87 | 21.41 |
| `B -> H` | cold | -74.35 | 57.55 | -53.80 | 14.39 |
| `A -> I` | cold | -45.58 | 110.29 | -49.30 | 45.16 |
| `B -> J` | cold | -19.50 | 21.36 | -42.13 | 11.78 |
| `A -> G` | warm | -101.64 | 15.82 | -110.28 | 81.91 |
| `B -> H` | warm | -90.60 | 67.73 | -36.23 | 23.01 |

### 4.3 Section 5 回帰・負例テスト（Run #100: 4/4 PASS）

1. `geom_nontrap_process_restart_isolation`: **PASS**（`fixtureMulDivCalls=3594`, `internalMulDivCalls=0`, `targetInt3Observed=0`, `kwemuEntryFallbacks=0`, `prologueMismatches=0`, `entryPrologueBeforeHex == entryPrologueAfterRunHex == "554889e5b8ffffff"`）
2. `geom_nontrap_opt_disconnected_hook_fails`: **PASS**（接続解除で `fixtureMulDivCalls=0`, `hookBound=false` を確実に失格検出）
3. `geom_nontrap_opt_single_call_perturb_changes_checksum`: **PASS**（単一呼出摂動で `nonTrapCalls=3552`, `targetInt3Observed=0`, `prologueMismatches=0`, `entryByte=85` のまま `CHECKSUM_MISMATCH` を検出）
4. `geom_nontrap_opt_wasm_sha256_mismatch_rejects_before_launch`: **PASS**（`phase=hash_verify`, `errorCode=HASH_MISMATCH`, `targetUrl=/win32_mbt.wasm`, `httpStatus=200` で起動前拒否）

## 5. 再現コマンド

`package.json` には `test` スクリプトのみ定義されているため、TypeScript 型検査は CI（`.github/workflows/ci.yml`）と同じ `tsc -p tsconfig.json` を使用し、CLI は `./bin/winecute` を直接実行します。

```bash
# 1. TypeScript 厳格型検査（.github/workflows/ci.yml 準拠）
npm ci
mkdir -p /tmp/ts-check
npm --prefix /tmp/ts-check install --no-save typescript@5.7.3 @types/node@22.10.5
/tmp/ts-check/node_modules/.bin/tsc -p tsconfig.json --typeRoots /tmp/ts-check/node_modules/@types

# 2. ユニット・負例・回帰テスト（Wasm 契約テストを含める場合は環境変数を指定）
WINECUTE_TEST_WIN32_WASM="$WIN32_WASM_PATH" \
WINECUTE_TEST_WIN32_CAPABILITIES="$WIN32_CAPABILITIES_PATH" \
npm test

# 3. 第二 PE fixture (geom.exe) のビルド
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra fixtures/geom/geom.c -o fixtures/geom/geom.exe -lkernel32

# 4. probe.exe 統合ブラウザ評価（A0-J + 19 負例 + 均衡化 N-sweep 診断）
./bin/winecute browser-eval \
  --execute-out /tmp/execute-out \
  --unmodified-execute-out /tmp/execute-out-unmodified \
  --pe fixtures/probe/probe.exe \
  --helper-dll fixtures/probe/probe_helper.dll \
  --branch-b-dll fixtures/probe/probe_branch_b.dll \
  --fault-pe fixtures/probe/probe_fault.exe \
  --postcommit-fault-pe fixtures/probe/probe_postcommit_fault.exe \
  --dist-spec /tmp/dist_execute_spec \
  --plan /tmp/exec_plan_spec.json \
  --win32-wasm "$WIN32_WASM_PATH" \
  --win32-capabilities "$WIN32_CAPABILITIES_PATH" \
  --win32-build-record "$WIN32_BUILD_RECORD_PATH" \
  --wine-bin "$WINE_BIN" \
  --trials-cold 10 \
  --trials-warm 10 \
  --run-diagnostics \
  --out /tmp/browser_eval_report.json

# 5. geom.exe 評価（low/high cold 5 + warm 5 + 4 回帰・負例テスト）
./bin/winecute geom-eval \
  --execute-out /tmp/execute-out \
  --pe fixtures/geom/geom.exe \
  --dist-spec /tmp/dist_geom_spec \
  --win32-wasm "$WIN32_WASM_PATH" \
  --win32-capabilities "$WIN32_CAPABILITIES_PATH" \
  --win32-build-record "$WIN32_BUILD_RECORD_PATH" \
  --wine-bin "$WINE_BIN" \
  --trials-cold 5 \
  --trials-warm 5 \
  --out /tmp/geom_eval_report.json
```
