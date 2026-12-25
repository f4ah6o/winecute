# winecute

Wine Runtime Specializer: decides which runtime files to deliver and when (`eager` / `deferred` / `excluded`) per Windows x64 PE executable to reduce initial transfer size while preserving identical execution behavior.

## CLI Workflow

```sh
winecute inspect probe.exe --out imports.json
winecute inventory runtime/ --out inventory.json
winecute trace probe.exe --runtime runtime/ --out trace.jsonl
winecute plan --imports imports.json --inventory inventory.json --trace trace.jsonl --out plan.json
winecute pack --plan plan.json --runtime runtime/ --out dist/probe
winecute verify dist/probe
winecute bench --fixture probe --out results.json
```

## Architecture

- `src/pe/parser.ts`: Zero-dependency PE32+ (AMD64) parser handling DOS/COFF/Optional64 headers, sections, RVA-to-offset mapping, standard & delay imports (by name and ordinal), export directory, and export forwarders, with strict negative guards (PE32/ARM64 rejection, truncation, u32 overflow, overlapping sections, missing NUL terminators, out-of-range RVAs).
- `src/resolver/dll-resolver.ts`: Wine x86-64 DLL search order (app dir -> `system32`), case-insensitive matching with ambiguity refusal, API Set redirection, and forwarder cycle detection.
- `src/inventory/inventory.ts`: Security-hardened runtime inventory rejecting symlinks, absolute paths, path traversal, and case collisions, while classifying Wasm/DLL/font/registry/archive/boot-essential assets.
- `src/trace/tracer.ts`: Separates static imports, actual runtime loads, dynamic loads, and actual API calls.
- `src/plan/planner.ts`: Deterministic `plan.v1.json` generator (no timestamps or host absolute paths; conservative default retention; offline mode fails on missing required dependencies).
- `src/pack/packer.ts` & `src/verify/verifier.ts`: Reproducible non-destructive packer and integrity-checked delivery adapter tracking fallback-to-full counts.
- `src/bench/bench.ts`: Alternating cold/warm benchmark harness (Conditions A/B in v0.1; A/B/C/D with `win32.mbt` in PR 2).

## Verification

```sh
npm ci
npx --yes -p typescript@5.7.3 -p @types/node@22.10.5 tsc --noEmit
npm test
```

## Disabling Specialization / Host API Replacement

- Pass `--profile online` without `--exclude-unobserved-optional` for conservative retention of all runtime files.
- Host-side `win32.mbt` API replacement is strictly opt-in and disabled by default.
