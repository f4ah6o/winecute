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

export type TraceFailureCode =
  | "WINE_NOT_FOUND"
  | "TIMEOUT"
  | "SIGNAL"
  | "NON_ZERO_EXIT"
  | "PARTIAL_LOG"
  | "OUTPUT_LIMIT_EXCEEDED";

export interface TraceMetadataHeader {
  kind: "trace_header";
  schemaVersion: 2;
  mode: "dynamic" | "static_only";
  dynamicallyObserved: boolean;
  runtimeDir: string;
  runtimeUsageProven: boolean;
  failureCode: TraceFailureCode | null;
  exitCode: number | null;
  signal: string | null;
}

export interface TraceEvent {
  seq: number;
  kind: TraceEventKind;
  dll: string;
  symbol: string | null;
  source: "pe_header" | "wine_loaddll" | "probe_stdout";
  synchronous: boolean;
  rawPath?: string;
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
      const rawPath = loadedMatch[1];
      const dll = normalizeDllName(rawPath);
      if (!seenLoaded.has(dll)) {
        seenLoaded.add(dll);
        events.push({
          seq: seq++,
          kind: "actual_load",
          dll,
          symbol: null,
          source: "wine_loaddll",
          synchronous: true,
          rawPath,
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

export interface TraceRunOptions {
  wineBin?: string;
  staticOnly?: boolean;
  timeoutMs?: number;
  maxOutputBytes?: number;
  requireDoneMarker?: boolean;
}

export interface TraceRunResult {
  ok: boolean;
  failureCode: TraceFailureCode | null;
  failureMessage: string | null;
  header: TraceMetadataHeader;
  events: TraceEvent[];
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  runner: "wine64" | "static_only";
}

function checkRuntimeUsageProven(loadEvents: TraceEvent[], runtimeDir: string): boolean {
  // Never treat WINECUTE_RUNTIME_DIR env var alone as proof; require observed loaded paths
  // inside Wine's +loaddll output to actually reference the target runtime directory.
  const normRoot = path.resolve(runtimeDir).replace(/\\/g, "/").toLowerCase();
  for (const ev of loadEvents) {
    if (!ev.rawPath) continue;
    const normLoaded = ev.rawPath.replace(/\\/g, "/").toLowerCase();
    if (normLoaded.includes(normRoot)) {
      return true;
    }
  }
  return false;
}

export function runPeTrace(
  pePath: string,
  runtimeDir: string,
  peArgs: string[] = [],
  optionsOrWineBin: TraceRunOptions | string = {},
): TraceRunResult {
  const opts: TraceRunOptions =
    typeof optionsOrWineBin === "string" ? { wineBin: optionsOrWineBin } : optionsOrWineBin;
  const wineBin = opts.wineBin ?? "wine64";
  const staticOnly = opts.staticOnly === true;
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const maxOutputBytes = opts.maxOutputBytes ?? 16 * 1024 * 1024;
  const requireDoneMarker = opts.requireDoneMarker === true;

  const peBytes = new Uint8Array(readFileSync(pePath));
  const pe = parsePe32Plus(peBytes);
  const staticEvents: TraceEvent[] = [];
  let seq = 1;

  for (const imp of [...pe.imports, ...pe.delayImports]) {
    staticEvents.push({
      seq: seq++,
      kind: "static_import",
      dll: imp.normalizedDll,
      symbol: null,
      source: "pe_header",
      synchronous: imp.kind === "standard",
    });
  }

  if (staticOnly) {
    const header: TraceMetadataHeader = {
      kind: "trace_header",
      schemaVersion: 2,
      mode: "static_only",
      dynamicallyObserved: false,
      runtimeDir: path.resolve(runtimeDir),
      runtimeUsageProven: false,
      failureCode: null,
      exitCode: null,
      signal: null,
    };
    return {
      ok: true,
      failureCode: null,
      failureMessage: null,
      header,
      events: staticEvents,
      exitCode: null,
      signal: null,
      stdout: "",
      stderr: "",
      runner: "static_only",
    };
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
    timeout: timeoutMs,
    maxBuffer: maxOutputBytes,
  });

  const stdout = res.stdout ?? "";
  const stderr = res.stderr ?? "";
  const errCode = (res.error as NodeJS.ErrnoException | undefined)?.code;

  let failureCode: TraceFailureCode | null = null;
  let failureMessage: string | null = null;

  if (errCode === "ENOENT") {
    failureCode = "WINE_NOT_FOUND";
    failureMessage = `Wine binary "${wineBin}" not found`;
  } else if (errCode === "ENOBUFS") {
    failureCode = "OUTPUT_LIMIT_EXCEEDED";
    failureMessage = `Trace output exceeded maxOutputBytes (${maxOutputBytes})`;
  } else if (errCode === "ETIMEDOUT") {
    failureCode = "TIMEOUT";
    failureMessage = `Trace timed out after ${timeoutMs}ms`;
  } else if (res.signal) {
    failureCode = "SIGNAL";
    failureMessage = `Trace terminated by signal ${res.signal}`;
  } else if (res.status !== 0) {
    failureCode = "NON_ZERO_EXIT";
    failureMessage = `Trace exited with non-zero status ${String(res.status)}`;
  }

  const loadEvents = parseWineLoadDllLines(stderr, seq);
  seq += loadEvents.length;
  const probeEvents = parseProbeTraceLines(stdout, seq);

  if (!failureCode && requireDoneMarker && !stdout.includes("WINECUTE_PROBE_DONE")) {
    failureCode = "PARTIAL_LOG";
    failureMessage = "Trace exited 0 but completion marker WINECUTE_PROBE_DONE was missing (partial log)";
  }

  const runtimeUsageProven = checkRuntimeUsageProven(loadEvents, runtimeDir);
  const header: TraceMetadataHeader = {
    kind: "trace_header",
    schemaVersion: 2,
    mode: "dynamic",
    dynamicallyObserved: failureCode === null,
    runtimeDir: path.resolve(runtimeDir),
    runtimeUsageProven,
    failureCode,
    exitCode: res.status,
    signal: res.signal ?? null,
  };

  return {
    ok: failureCode === null,
    failureCode,
    failureMessage,
    header,
    events: [...staticEvents, ...loadEvents, ...probeEvents],
    exitCode: res.status,
    signal: res.signal ?? null,
    stdout,
    stderr,
    runner: "wine64",
  };
}

export function serializeTraceJsonl(events: TraceEvent[], header?: TraceMetadataHeader): string {
  const lines: string[] = [];
  if (header) {
    lines.push(JSON.stringify(header));
  }
  for (const e of events) {
    lines.push(JSON.stringify(e));
  }
  return lines.join("\n") + (lines.length > 0 ? "\n" : "");
}

export function parseTraceJsonlWithMeta(text: string): {
  header: TraceMetadataHeader | null;
  events: TraceEvent[];
} {
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  let header: TraceMetadataHeader | null = null;
  const events: TraceEvent[] = [];
  for (const line of lines) {
    const parsed = JSON.parse(line) as TraceMetadataHeader | TraceEvent;
    if (parsed.kind === "trace_header") {
      header = parsed;
    } else {
      events.push(parsed);
    }
  }
  return { header, events };
}

export function parseTraceJsonl(text: string): TraceEvent[] {
  return parseTraceJsonlWithMeta(text).events;
}
