/**
 * Test-only 0-import WebAssembly binaries and independent reference checksum
 * calculators for Round 4 negative tests. Never shipped in distribution builds.
 */

function encodeUleb128(value: number): number[] {
  const out: number[] = [];
  let v = value >>> 0;
  for (;;) {
    const byte = v & 0x7f;
    v >>>= 7;
    out.push(v !== 0 ? byte | 0x80 : byte);
    if (v === 0) break;
  }
  return out;
}

function encodeSleb128(value: bigint): number[] {
  const out: number[] = [];
  let v = value;
  for (;;) {
    const byte = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (byte & 0x40) === 0) || (v === -1n && (byte & 0x40) !== 0);
    out.push(done ? byte : byte | 0x80);
    if (done) break;
  }
  return out;
}

function wasmSection(id: number, payload: number[]): number[] {
  return [id, ...encodeUleb128(payload.length), ...payload];
}

/**
 * Minimal valid 0-import WebAssembly binary exporting `win32_mul_div(a, b, c) -> i32`
 * that returns `((a ^ b ^ c) + 1)` on every call.
 * Used in Negative Test #8 to prove all-call Wasm replacement affects guest CHECKSUM.
 */
export function buildTestOnlyFaultDeltaMulDivWasm(): Buffer {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x08, 0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x11, 0x01, 0x0d,
    0x77, 0x69, 0x6e, 0x33, 0x32, 0x5f, 0x6d, 0x75, 0x6c, 0x5f, 0x64, 0x69, 0x76,
    0x00, 0x00,
    0x0a, 0x0f, 0x01, 0x0d, 0x00,
    0x20, 0x00, 0x20, 0x01, 0x73, 0x20, 0x02, 0x73, 0x41, 0x01, 0x6a, 0x0b,
  ]);
}

/**
 * Valid 0-import WebAssembly binary exporting `win32_mul_div(a, b, c) -> i32`
 * that computes exact Win32 MulDiv semantics for every call, EXCEPT on the
 * single first occurrence of `(targetA, targetB, targetC)` where it adds `+1`
 * (wrapping i32) using an internal one-shot mutable global.
 * Used ONLY in Negative Test #11 (single-call +1 fault-delta exact checksum).
 */
export function buildTestOnlySingleCallPerturbMulDivWasm(
  targetA: number,
  targetB: number,
  targetC: number,
): Buffer {
  const typeSection = wasmSection(1, [0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f]);
  const funcSection = wasmSection(3, [0x01, 0x00]);
  // 1 mutable i32 global initialized to 0 (tracks one-shot perturbation)
  const globalSection = wasmSection(6, [0x01, 0x7f, 0x01, 0x41, 0x00, 0x0b]);
  const exportName = Array.from(Buffer.from("win32_mul_div", "utf8"));
  const exportSection = wasmSection(7, [0x01, ...encodeUleb128(exportName.length), ...exportName, 0x00, 0x00]);

  // Locals: params 0:a(i32), 1:b(i32), 2:c(i32); extra: 3:res(i32), 4:neg(i32),
  // 5:prod(i64), 6:denom(i64), 7:abs_prod(i64), 8:abs_denom(i64), 9:q(i64)
  const body: number[] = [
    0x02, // 2 local groups
    0x02, 0x7f, // 2 x i32
    0x05, 0x7e, // 5 x i64

    // if (c == 0) { res = -1; } else { exact MulDiv }
    0x20, 0x02,
    0x45,
    0x04, 0x40,
      0x41, 0x7f,
      0x21, 0x03,
    0x05,
      // prod = i64(a) * i64(b)
      0x20, 0x00, 0xac,
      0x20, 0x01, 0xac,
      0x7e,
      0x21, 0x05,
      // denom = i64(c)
      0x20, 0x02, 0xac,
      0x21, 0x06,
      // neg = (prod < 0) ^ (denom < 0)
      0x20, 0x05, 0x42, 0x00, 0x53,
      0x20, 0x06, 0x42, 0x00, 0x53,
      0x73,
      0x21, 0x04,
      // abs_prod = prod < 0 ? -prod : prod
      0x20, 0x05, 0x42, 0x00, 0x53,
      0x04, 0x7e,
        0x42, 0x00, 0x20, 0x05, 0x7d,
      0x05,
        0x20, 0x05,
      0x0b,
      0x21, 0x07,
      // abs_denom = denom < 0 ? -denom : denom
      0x20, 0x06, 0x42, 0x00, 0x53,
      0x04, 0x7e,
        0x42, 0x00, 0x20, 0x06, 0x7d,
      0x05,
        0x20, 0x06,
      0x0b,
      0x21, 0x08,
      // q = (abs_prod + (abs_denom >> 1)) /u abs_denom
      0x20, 0x07,
      0x20, 0x08, 0x42, 0x01, 0x88,
      0x7c,
      0x20, 0x08,
      0x80,
      0x21, 0x09,
      // overflow check + sign application
      0x20, 0x04,
      0x04, 0x7f,
        0x20, 0x09,
        0x42, ...encodeSleb128(2147483648n),
        0x56,
        0x04, 0x7f,
          0x41, 0x7f,
        0x05,
          0x42, 0x00, 0x20, 0x09, 0x7d, 0xa7,
        0x0b,
      0x05,
        0x20, 0x09,
        0x42, ...encodeSleb128(2147483647n),
        0x56,
        0x04, 0x7f,
          0x41, 0x7f,
        0x05,
          0x20, 0x09, 0xa7,
        0x0b,
      0x0b,
      0x21, 0x03,
    0x0b,

    // One-shot single-call +1 perturbation on exact (targetA, targetB, targetC)
    0x23, 0x00,
    0x45,
    0x04, 0x40,
      0x20, 0x00, 0x41, ...encodeSleb128(BigInt(targetA | 0)), 0x46,
      0x20, 0x01, 0x41, ...encodeSleb128(BigInt(targetB | 0)), 0x46,
      0x71,
      0x20, 0x02, 0x41, ...encodeSleb128(BigInt(targetC | 0)), 0x46,
      0x71,
      0x04, 0x40,
        0x41, 0x01, 0x24, 0x00,
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
      0x0b,
    0x0b,

    0x20, 0x03,
    0x0b,
  ];

  const codeSection = wasmSection(10, [0x01, ...encodeUleb128(body.length), ...body]);
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSection,
    ...funcSection,
    ...globalSection,
    ...exportSection,
    ...codeSection,
  ]);
}

function fnv1aU32(h: number, v: number): number {
  let x = h >>> 0;
  const u = v >>> 0;
  x = Math.imul(x ^ (u & 0xff), 16777619) >>> 0;
  x = Math.imul(x ^ ((u >>> 8) & 0xff), 16777619) >>> 0;
  x = Math.imul(x ^ ((u >>> 16) & 0xff), 16777619) >>> 0;
  x = Math.imul(x ^ ((u >>> 24) & 0xff), 16777619) >>> 0;
  return x >>> 0;
}

export function referenceMulDiv(a: number, b: number, c: number): number {
  const ai = BigInt(a | 0);
  const bi = BigInt(b | 0);
  const ci = BigInt(c | 0);
  if (ci === 0n) return -1;
  const prod = ai * bi;
  const neg = (prod < 0n) !== (ci < 0n);
  const absProd = prod < 0n ? -prod : prod;
  const absDenom = ci < 0n ? -ci : ci;
  const q = (absProd + (absDenom >> 1n)) / absDenom;
  if (neg) {
    if (q > 2147483648n) return -1;
    return Number(-q) | 0;
  }
  if (q > 2147483647n) return -1;
  return Number(q) | 0;
}

/**
 * Independently computes the exact CHECKSUM emitted by `fixtures/probe/probe.c`
 * (including the 10 ABI check calls, the main MulDiv loop, and `helper_mix`)
 * for branch "a", optionally with a +delta perturbation at a single loop iteration.
 */
export function computeExpectedProbeAChecksum(params: {
  seed: number;
  iterations: number;
  perturbAtIteration?: number;
  perturbDelta?: number;
}): { checksum: string; targetTuple: [number, number, number] | null } {
  let checksum = 2166136261 >>> 0;
  let acc = params.seed | 0;
  const abiInputs: Array<[number, number, number]> = [
    [3, 5, 2],
    [1, 1, 2],
    [-1, 1, 2],
    [-3, -5, 2],
    [7, 11, 0],
    [-2147483648, 0, 1],
    [0, -2147483648, 1],
    [-2147483648, 1, 0],
    [2147483647, 2, 1],
    [17, 19, 5],
  ];
  for (const [a, b, c] of abiInputs) {
    const r = referenceMulDiv(a, b, c);
    checksum = fnv1aU32(checksum, r >>> 0);
  }
  let targetTuple: [number, number, number] | null = null;
  for (let i = 1; i <= params.iterations; i++) {
    const a = (acc ^ Math.imul(i, 2654435761)) | 0;
    const b = ((i % 997) - 498) | 0;
    const c = ((i % 251) + 1) | 0;
    let r = referenceMulDiv(a, b, c);
    if (params.perturbAtIteration === i) {
      targetTuple = [a, b, c];
      r = (r + (params.perturbDelta ?? 1)) | 0;
    }
    checksum = fnv1aU32(checksum, r >>> 0);
    acc = (r ^ i) | 0;
  }
  const mixed = (Math.imul(acc, 31) ^ ((params.seed + 17) | 0)) | 0;
  checksum = fnv1aU32(checksum, mixed >>> 0);
  return {
    checksum: `0x${(checksum >>> 0).toString(16).padStart(8, "0")}`,
    targetTuple,
  };
}
