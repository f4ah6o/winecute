import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { parsePe32Plus } from "../pe/parser.ts";
import { normalizeDllName } from "../resolver/dll-resolver.ts";

export type TraceEventKind =
  | "static_import"
  | "actual_load"
  | "dynamic_load"
  | "actual_api_call"
  | "missing_load";

export interface TraceEvent {
  seq: number;
  kind: TraceEventKind;
  dll: string;
  symbol: string | null;
  source: "pe_header" | "wine_loaddll" | "probe_stdout";
  synchronous: boolean;
}

export function parseWineLoadDllLines(stderrText: string, startSeq: number): TraceEvent[] {
  const events: TraceEvent[] = [];
  let seq = startSeq;
  const seenLoaded = new Set<string>();
  const lines = stderrText.split(/\r?\n/);

  for (const line of lines) {
    // Wine WINEDEBUG=+loaddll format: trace:loaddll:build_module Loaded L"C:\\windows\\system32\\kernel32.dll" ...
    const loadedMatch = line.match(/Loaded\s+L?"([^"]+)"/i);
    if (loadedMatch && loadedMatch[1]) {
      const dll = normalizeDllName(loadedMatch[1]);
      if (!seenLoaded.has(dll)) {
        seenLoaded.add(dll);
        events.push({
          seq: seq++,
          kind: "actual_load",
          dll,
          symbol: null,
          source: "wine_loaddll",
          synchronous: true,
        });
      }
    }
  }
  return events;
}

export function parseProbeTraceLines(stdoutText: string, startSeq: number): TraceEvent[] {
  const events: TraceEvent[] = [];
  let seq = startSeq;
  for (const line of stdoutText.split(/\r?\n/)) {
    if (line.startsWith("DYNAMIC_LOAD ")) {
      const dll = normalizeDllName(line.slice("DYNAMIC_LOAD ".length).trim());
      events.push({
        seq: seq++,
        kind: "dynamic_load",
        dll,
        symbol: null,
        source: "probe_stdout",
        synchronous: true,
      });
    } else if (line.startsWith("MISSING_LOAD ")) {
      const dll = normalizeDllName(line.slice("MISSING_LOAD ".length).trim());
      events.push({
        seq: seq++,
        kind: "missing_load",
        dll,
        symbol: null,
        source: "probe_stdout",
        synchronous: true,
      });
    } else if (line.startsWith("API_CALL ")) {
      const parts = line.slice("API_CALL ".length).trim().split(/\s+/);
      const target = parts[0] ?? "";
      const bang = target.indexOf("!");
      const dll = bang > 0 ? normalizeDllName(target.slice(0, bang)) : "unknown.dll";
      const symbol = bang > 0 ? target.slice(bang + 1) : target;
      events.push({
        seq: seq++,
        kind: "actual_api_call",
        dll,
        symbol,
        source: "probe_stdout",
        synchronous: true,
      });
    }
  }
  return events;
}

export interface TraceRunResult {
  events: TraceEvent[];
  exitCode: number | null;
  stdout: string;
  stderr: string;
  runner: "wine64" | "static_only";
}

export function runPeTrace(
  pePath: string,
  runtimeDir: string,
  peArgs: string[] = [],
  wineBin = "wine64",
): TraceRunResult {
  const peBytes = new Uint8Array(readFileSync(pePath));
  const pe = parsePe32Plus(peBytes);
  const events: TraceEvent[] = [];
  let seq = 1;

  // Record static imports separately from actual runtime loads and API calls
  for (const imp of [...pe.imports, ...pe.delayImports]) {
    events.push({
      seq: seq++,
      kind: "static_import",
      dll: imp.normalizedDll,
      symbol: null,
      source: "pe_header",
      synchronous: imp.kind === "standard",
    });
  }

  const absPe = path.resolve(pePath);
  const res = spawnSync(wineBin, [absPe, ...peArgs], {
    cwd: path.dirname(absPe),
    env: {
      ...process.env,
      WINEDEBUG: "+loaddll",
      WINECUTE_RUNTIME_DIR: path.resolve(runtimeDir),
    },
    encoding: "utf8",
    timeout: 30_000,
  });

  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT") {
    return {
      events,
      exitCode: null,
      stdout: "",
      stderr: `wine binary "${wineBin}" not found`,
      runner: "static_only",
    };
  }

  const stdout = res.stdout ?? "";
  const stderr = res.stderr ?? "";
  const loadEvents = parseWineLoadDllLines(stderr, seq);
  seq += loadEvents.length;
  const probeEvents = parseProbeTraceLines(stdout, seq);

  return {
    events: [...events, ...loadEvents, ...probeEvents],
    exitCode: res.status,
    stdout,
    stderr,
    runner: "wine64",
  };
}

export function serializeTraceJsonl(events: TraceEvent[]): string {
  return events.map((e) => JSON.stringify(e)).join("\n") + (events.length > 0 ? "\n" : "");
}

export function parseTraceJsonl(text: string): TraceEvent[] {
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  return lines.map((l) => JSON.parse(l) as TraceEvent);
}
