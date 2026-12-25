# winecute

Wine Runtime Specializer: decides which runtime files to deliver and when (`eager` / `deferred` / `excluded`) per Windows x64 PE executable to reduce initial transfer size while preserving identical execution behavior.

## CLI Workflow

```sh
./bin/winecute inspect <pe.exe> --out imports.json
./bin/winecute inventory <runtimeDir> --out inventory.json
./bin/winecute trace <pe.exe> --runtime <runtimeDir> --out trace.jsonl --args "42 50000 a" --require-done-marker
./bin/winecute plan --imports imports.json --inventory inventory.json --trace trace.jsonl --profile online --out plan.json
./bin/winecute pack --plan plan.json --runtime <runtimeDir> --out dist/probe
./bin/winecute verify dist/probe
./bin/winecute bench --diagnostic native-wine-reference --fixture probe --pe <pe.exe> --trials 3 --out diag_wine.json
./bin/winecute bench --diagnostic wasm-replay --fixture probe --pe <pe.exe> --win32-wasm <wasm> --win32-capabilities <cap.json> --trials 3 --out diag_wasm.json
./bin/winecute bench --diagnostic delivery-simulation --fixture probe --pe <pe.exe> --runtime-full dist/full --runtime-spec dist/probe --trials 3 --out diag_delivery.json
```

> **Static-only trace**: Pass `--static-only` to `winecute trace` to extract PE static/delay imports without invoking Wine. Static-only traces are tagged `mode: "static_only"` and are rejected by `winecute plan` as dynamically observed input.

## Correction of Round 1 Benchmark Interpretation

In Round 1 (`#2`), `winecute bench` ran host `wine64` and then re-executed `Win32WasmBridge.executeProbeWorkload(...)` on the host and summed both durations. That measurement **did not** intercept guest-originated `MulDiv` inside Wine or Chromium and must **not** be treated as integrated A/B/C/D proof or mixed with Round 2 Chromium results.

Round 2 isolates all host-only modes under `--diagnostic` (`native-wine-reference`, `wasm-replay`, `delivery-simulation`), which explicitly emit `integratedPassEligible: false` and `guestReplacedApiCalls: null`, and separates `adapterSetupMs` from guest `firstResponseMs`.

## Verification

```sh
npm ci
npx --yes -p typescript@5.7.3 -p @types/node@22.10.5 tsc --noEmit
npm test
```

## Disabling Specialization / Host API Replacement

- Pass `--profile online` without `--exclude-unobserved-optional` for conservative retention of all runtime files.
- Host-side `win32.mbt` API replacement is strictly opt-in and disabled by default.
