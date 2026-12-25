/**
 * Zero-dependency read-only PE32+ (AMD64) parser.
 *
 * We intentionally do not depend on `pe-library` (v2.0.3) because it only
 * parses DOS/NT/Section containers and leaves Import, Delay-Import, Export,
 * and Export Forwarder tables unparsed, while also warning about untrusted
 * binary security risks. This parser operates directly on `Uint8Array` +
 * `DataView` with strict bounds, u32 overflow, section-overlap, NUL-terminator,
 * and cycle caps so it runs identically in Node.js and Chromium.
 */

export const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
export const IMAGE_FILE_MACHINE_I386 = 0x014c;
export const IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
export const PE32_MAGIC = 0x010b;
export const PE32_PLUS_MAGIC = 0x020b;

const MAX_SECTIONS = 96;
const MAX_CSTRING_BYTES = 512;
const MAX_IMPORT_DLLS = 4096;
const MAX_THUNKS_PER_DLL = 65536;
const MAX_EXPORTS = 65536;
const MAX_U32 = 0xffffffff;

export interface PeSection {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  sizeOfRawData: number;
  pointerToRawData: number;
  characteristics: number;
}

export interface PeImportSymbol {
  byOrdinal: boolean;
  ordinal: number | null;
  name: string | null;
  hint: number | null;
}

export interface PeImportDll {
  dll: string;
  normalizedDll: string;
  kind: "standard" | "delay";
  symbols: PeImportSymbol[];
}

export interface PeExportEntry {
  name: string | null;
  ordinal: number;
  rva: number;
  forwarder: string | null;
}

export interface Pe32PlusInfo {
  format: "PE32+";
  machine: "AMD64";
  machineCode: number;
  imageBase: string;
  sizeOfImage: number;
  sizeOfHeaders: number;
  sections: PeSection[];
  imports: PeImportDll[];
  delayImports: PeImportDll[];
  exports: PeExportEntry[];
}

export class PeParseError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`[${code}] ${message}`);
    this.name = "PeParseError";
    this.code = code;
  }
}

function addU32Checked(a: number, b: number, label: string): number {
  if (a < 0 || b < 0 || a > MAX_U32 || b > MAX_U32) {
    throw new PeParseError("U32_OVERFLOW", `${label}: operand out of u32 range (${a}, ${b})`);
  }
  const sum = a + b;
  if (sum > MAX_U32) {
    throw new PeParseError("U32_OVERFLOW", `${label}: u32 addition overflow (${a} + ${b})`);
  }
  return sum;
}

function assertFileRange(bufLen: number, offset: number, size: number, label: string): void {
  if (offset < 0 || size < 0 || offset > bufLen || size > bufLen - offset) {
    throw new PeParseError(
      "TRUNCATED",
      `${label}: range [${offset}, ${offset + size}) exceeds file length ${bufLen}`,
    );
  }
}

function readCString(bytes: Uint8Array, offset: number, maxEnd: number, label: string): string {
  if (offset < 0 || offset >= bytes.length || offset >= maxEnd) {
    throw new PeParseError("OUT_OF_RANGE", `${label}: string start ${offset} out of bounds`);
  }
  const limit = Math.min(bytes.length, maxEnd, offset + MAX_CSTRING_BYTES);
  let end = offset;
  while (end < limit && bytes[end] !== 0) {
    end++;
  }
  if (end >= limit || bytes[end] !== 0) {
    throw new PeParseError(
      "MISSING_NUL_TERMINATOR",
      `${label}: unterminated ASCII string starting at file offset ${offset}`,
    );
  }
  return new TextDecoder("ascii").decode(bytes.subarray(offset, end));
}

function mapRvaToOffset(
  rva: number,
  size: number,
  sections: PeSection[],
  sizeOfHeaders: number,
  fileLen: number,
  label: string,
): { offset: number; maxEnd: number } {
  const rvaEnd = addU32Checked(rva, size, `${label} RVA+size`);
  if (rva < sizeOfHeaders && rvaEnd <= sizeOfHeaders) {
    assertFileRange(fileLen, rva, size, label);
    return { offset: rva, maxEnd: Math.min(sizeOfHeaders, fileLen) };
  }
  for (const s of sections) {
    if (s.sizeOfRawData === 0) continue;
    const secRvaEnd = addU32Checked(s.virtualAddress, s.sizeOfRawData, `section ${s.name} raw RVA`);
    if (rva >= s.virtualAddress && rvaEnd <= secRvaEnd) {
      const delta = rva - s.virtualAddress;
      const offset = addU32Checked(s.pointerToRawData, delta, `${label} file offset`);
      const secFileEnd = addU32Checked(s.pointerToRawData, s.sizeOfRawData, `section ${s.name} file end`);
      assertFileRange(fileLen, offset, size, label);
      return { offset, maxEnd: Math.min(secFileEnd, fileLen) };
    }
  }
  throw new PeParseError(
    "RVA_OUT_OF_RANGE",
    `${label}: RVA 0x${rva.toString(16)} (size ${size}) does not map to any file-backed section`,
  );
}

function validateSectionOverlaps(sections: PeSection[], fileLen: number): void {
  const virtRanges: Array<{ start: number; end: number; name: string }> = [];
  const rawRanges: Array<{ start: number; end: number; name: string }> = [];

  for (const s of sections) {
    const virtSpan = Math.max(s.virtualSize, s.sizeOfRawData);
    if (virtSpan > 0) {
      const vEnd = addU32Checked(s.virtualAddress, virtSpan, `section ${s.name} virtual range`);
      virtRanges.push({ start: s.virtualAddress, end: vEnd, name: s.name });
    }
    if (s.sizeOfRawData > 0) {
      const rEnd = addU32Checked(s.pointerToRawData, s.sizeOfRawData, `section ${s.name} raw range`);
      assertFileRange(fileLen, s.pointerToRawData, s.sizeOfRawData, `section ${s.name} raw data`);
      rawRanges.push({ start: s.pointerToRawData, end: rEnd, name: s.name });
    }
  }

  const checkOverlap = (
    ranges: Array<{ start: number; end: number; name: string }>,
    kind: string,
  ): void => {
    ranges.sort((a, b) => a.start - b.start);
    for (let i = 1; i < ranges.length; i++) {
      const prev = ranges[i - 1]!;
      const cur = ranges[i]!;
      if (cur.start < prev.end) {
        throw new PeParseError(
          "OVERLAPPING_SECTIONS",
          `Overlapping ${kind} section ranges: ${prev.name} [0x${prev.start.toString(16)}, 0x${prev.end.toString(16)}) and ${cur.name} [0x${cur.start.toString(16)}, 0x${cur.end.toString(16)})`,
        );
      }
    }
  };

  checkOverlap(virtRanges, "virtual");
  checkOverlap(rawRanges, "raw");
}

function parseThunkTable64(
  bytes: Uint8Array,
  view: DataView,
  thunkRva: number,
  sections: PeSection[],
  sizeOfHeaders: number,
  label: string,
): PeImportSymbol[] {
  const symbols: PeImportSymbol[] = [];
  for (let idx = 0; idx < MAX_THUNKS_PER_DLL; idx++) {
    const entryRva = addU32Checked(thunkRva, idx * 8, `${label} thunk[${idx}]`);
    const { offset } = mapRvaToOffset(entryRva, 8, sections, sizeOfHeaders, bytes.length, `${label} thunk[${idx}]`);
    const val = view.getBigUint64(offset, true);
    if (val === 0n) {
      return symbols;
    }
    const isOrdinal = (val & 0x8000_0000_0000_0000n) !== 0n;
    if (isOrdinal) {
      const ordinal = Number(val & 0xffffn);
      if ((val & 0x7fff_ffff_ffff_0000n) !== 0n) {
        throw new PeParseError("INVALID_THUNK", `${label}: non-zero reserved bits in ordinal thunk`);
      }
      symbols.push({ byOrdinal: true, ordinal, name: null, hint: null });
    } else {
      if ((val & 0x7fff_ffff_8000_0000n) !== 0n) {
        throw new PeParseError("INVALID_THUNK", `${label}: Hint/Name RVA exceeds 31-bit range`);
      }
      const hintNameRva = Number(val);
      const hn = mapRvaToOffset(hintNameRva, 3, sections, sizeOfHeaders, bytes.length, `${label} hint/name`);
      const hint = view.getUint16(hn.offset, true);
      const name = readCString(bytes, hn.offset + 2, hn.maxEnd, `${label} import symbol`);
      symbols.push({ byOrdinal: false, ordinal: null, name, hint });
    }
  }
  throw new PeParseError("LIMIT_EXCEEDED", `${label}: thunk table exceeded ${MAX_THUNKS_PER_DLL} entries`);
}

export function parsePe32Plus(bytes: Uint8Array): Pe32PlusInfo {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  assertFileRange(bytes.length, 0, 64, "DOS header");
  if (view.getUint16(0, true) !== 0x5a4d) {
    throw new PeParseError("INVALID_DOS_MAGIC", "Missing MZ signature");
  }
  const lfanew = view.getUint32(0x3c, true);
  assertFileRange(bytes.length, lfanew, 24, "PE signature + COFF header");
  if (view.getUint32(lfanew, true) !== 0x00004550) {
    throw new PeParseError("INVALID_PE_SIGNATURE", "Missing PE\\0\\0 signature");
  }

  const coffOffset = lfanew + 4;
  const machine = view.getUint16(coffOffset, true);
  const numberOfSections = view.getUint16(coffOffset + 2, true);
  const sizeOfOptionalHeader = view.getUint16(coffOffset + 16, true);

  if (machine !== IMAGE_FILE_MACHINE_AMD64) {
    const label =
      machine === IMAGE_FILE_MACHINE_I386
        ? "PE32/x86 (0x014c)"
        : machine === IMAGE_FILE_MACHINE_ARM64
          ? "ARM64 (0xaa64)"
          : `0x${machine.toString(16)}`;
    throw new PeParseError(
      "UNSUPPORTED_MACHINE",
      `Unsupported PE machine ${label}; winecute v1 supports PE32+ AMD64 (0x8664) only`,
    );
  }
  if (numberOfSections === 0 || numberOfSections > MAX_SECTIONS) {
    throw new PeParseError(
      "INVALID_SECTION_COUNT",
      `NumberOfSections ${numberOfSections} out of valid range [1, ${MAX_SECTIONS}]`,
    );
  }

  const optOffset = coffOffset + 20;
  if (sizeOfOptionalHeader < 112) {
    throw new PeParseError("TRUNCATED", `SizeOfOptionalHeader ${sizeOfOptionalHeader} too small for PE32+`);
  }
  assertFileRange(bytes.length, optOffset, sizeOfOptionalHeader, "Optional header");

  const magic = view.getUint16(optOffset, true);
  if (magic !== PE32_PLUS_MAGIC) {
    const kind = magic === PE32_MAGIC ? "PE32 (0x010b)" : `0x${magic.toString(16)}`;
    throw new PeParseError("UNSUPPORTED_PE_FORMAT", `Unsupported Optional Header magic ${kind}; expected PE32+ (0x020b)`);
  }

  const imageBase = view.getBigUint64(optOffset + 24, true);
  const sizeOfImage = view.getUint32(optOffset + 56, true);
  const sizeOfHeaders = view.getUint32(optOffset + 60, true);
  const numberOfRvaAndSizes = view.getUint32(optOffset + 108, true);

  const dataDirOffset = optOffset + 112;
  const maxDirsInOpt = Math.floor((sizeOfOptionalHeader - 112) / 8);
  const dirCount = Math.min(numberOfRvaAndSizes, maxDirsInOpt);

  const getDataDir = (index: number): { rva: number; size: number } => {
    if (index >= dirCount) return { rva: 0, size: 0 };
    const off = dataDirOffset + index * 8;
    return { rva: view.getUint32(off, true), size: view.getUint32(off + 4, true) };
  };

  const sectionTableOffset = optOffset + sizeOfOptionalHeader;
  assertFileRange(bytes.length, sectionTableOffset, numberOfSections * 40, "Section table");
  const sections: PeSection[] = [];
  for (let i = 0; i < numberOfSections; i++) {
    const off = sectionTableOffset + i * 40;
    const rawName = bytes.subarray(off, off + 8);
    const nulIdx = rawName.indexOf(0);
    const name = new TextDecoder("ascii").decode(nulIdx >= 0 ? rawName.subarray(0, nulIdx) : rawName);
    sections.push({
      name,
      virtualSize: view.getUint32(off + 8, true),
      virtualAddress: view.getUint32(off + 12, true),
      sizeOfRawData: view.getUint32(off + 16, true),
      pointerToRawData: view.getUint32(off + 20, true),
      characteristics: view.getUint32(off + 36, true),
    });
  }
  validateSectionOverlaps(sections, bytes.length);

  // Standard Import Directory [1]
  const imports: PeImportDll[] = [];
  const importDir = getDataDir(1);
  if (importDir.rva !== 0 && importDir.size !== 0) {
    for (let i = 0; i < MAX_IMPORT_DLLS; i++) {
      const descRva = addU32Checked(importDir.rva, i * 20, `import descriptor[${i}]`);
      const { offset } = mapRvaToOffset(descRva, 20, sections, sizeOfHeaders, bytes.length, `import descriptor[${i}]`);
      const originalFirstThunk = view.getUint32(offset, true);
      const timeDateStamp = view.getUint32(offset + 4, true);
      const forwarderChain = view.getUint32(offset + 8, true);
      const nameRva = view.getUint32(offset + 12, true);
      const firstThunk = view.getUint32(offset + 16, true);
      if (
        originalFirstThunk === 0 &&
        timeDateStamp === 0 &&
        forwarderChain === 0 &&
        nameRva === 0 &&
        firstThunk === 0
      ) {
        break;
      }
      if (i === MAX_IMPORT_DLLS - 1) {
        throw new PeParseError("LIMIT_EXCEEDED", `Import directory exceeded ${MAX_IMPORT_DLLS} DLLs`);
      }
      const nameMap = mapRvaToOffset(nameRva, 1, sections, sizeOfHeaders, bytes.length, `import DLL name[${i}]`);
      const dll = readCString(bytes, nameMap.offset, nameMap.maxEnd, `import DLL name[${i}]`);
      const thunkRva = originalFirstThunk !== 0 ? originalFirstThunk : firstThunk;
      const symbols =
        thunkRva !== 0
          ? parseThunkTable64(bytes, view, thunkRva, sections, sizeOfHeaders, `import ${dll}`)
          : [];
      imports.push({ dll, normalizedDll: dll.toLowerCase(), kind: "standard", symbols });
    }
  }

  // Delay Import Directory [13]
  const delayImports: PeImportDll[] = [];
  const delayDir = getDataDir(13);
  if (delayDir.rva !== 0 && delayDir.size !== 0) {
    for (let i = 0; i < MAX_IMPORT_DLLS; i++) {
      const descRva = addU32Checked(delayDir.rva, i * 32, `delay import descriptor[${i}]`);
      const { offset } = mapRvaToOffset(
        descRva,
        32,
        sections,
        sizeOfHeaders,
        bytes.length,
        `delay import descriptor[${i}]`,
      );
      const attrs = view.getUint32(offset, true);
      const rawName = view.getUint32(offset + 4, true);
      const rawInt = view.getUint32(offset + 16, true);
      const rawIat = view.getUint32(offset + 12, true);
      if (attrs === 0 && rawName === 0 && rawInt === 0 && rawIat === 0) {
        break;
      }
      if (i === MAX_IMPORT_DLLS - 1) {
        throw new PeParseError("LIMIT_EXCEEDED", `Delay import directory exceeded ${MAX_IMPORT_DLLS} DLLs`);
      }
      const isRva = (attrs & 1) !== 0;
      const toRva = (val: number, field: string): number => {
        if (val === 0) return 0;
        if (isRva) return val;
        const diff = BigInt(val) - imageBase;
        if (diff < 0n || diff > BigInt(MAX_U32)) {
          throw new PeParseError("RVA_OUT_OF_RANGE", `Delay import ${field} VA cannot convert to RVA`);
        }
        return Number(diff);
      };
      const nameRva = toRva(rawName, "Name");
      const intRva = toRva(rawInt !== 0 ? rawInt : rawIat, "INT");
      const nameMap = mapRvaToOffset(nameRva, 1, sections, sizeOfHeaders, bytes.length, `delay DLL name[${i}]`);
      const dll = readCString(bytes, nameMap.offset, nameMap.maxEnd, `delay DLL name[${i}]`);
      const symbols =
        intRva !== 0
          ? parseThunkTable64(bytes, view, intRva, sections, sizeOfHeaders, `delay import ${dll}`)
          : [];
      delayImports.push({ dll, normalizedDll: dll.toLowerCase(), kind: "delay", symbols });
    }
  }

  // Export Directory [0]
  const exports: PeExportEntry[] = [];
  const exportDir = getDataDir(0);
  if (exportDir.rva !== 0 && exportDir.size !== 0) {
    const exportEnd = addU32Checked(exportDir.rva, exportDir.size, "export directory range");
    const { offset } = mapRvaToOffset(exportDir.rva, 40, sections, sizeOfHeaders, bytes.length, "export directory");
    const ordinalBase = view.getUint32(offset + 16, true);
    const numberOfFunctions = view.getUint32(offset + 20, true);
    const numberOfNames = view.getUint32(offset + 24, true);
    const addrOfFunctions = view.getUint32(offset + 28, true);
    const addrOfNames = view.getUint32(offset + 32, true);
    const addrOfNameOrdinals = view.getUint32(offset + 36, true);

    if (numberOfFunctions > MAX_EXPORTS || numberOfNames > MAX_EXPORTS) {
      throw new PeParseError("LIMIT_EXCEEDED", `Export count exceeds ${MAX_EXPORTS}`);
    }

    const eatMap =
      numberOfFunctions > 0
        ? mapRvaToOffset(addrOfFunctions, numberOfFunctions * 4, sections, sizeOfHeaders, bytes.length, "EAT")
        : null;
    const enptMap =
      numberOfNames > 0
        ? mapRvaToOffset(addrOfNames, numberOfNames * 4, sections, sizeOfHeaders, bytes.length, "ENPT")
        : null;
    const eotMap =
      numberOfNames > 0
        ? mapRvaToOffset(addrOfNameOrdinals, numberOfNames * 2, sections, sizeOfHeaders, bytes.length, "EOT")
        : null;

    const namedIndices = new Set<number>();
    for (let i = 0; i < numberOfNames; i++) {
      const nameRva = view.getUint32(enptMap!.offset + i * 4, true);
      const ordIdx = view.getUint16(eotMap!.offset + i * 2, true);
      if (ordIdx >= numberOfFunctions) {
        throw new PeParseError("RVA_OUT_OF_RANGE", `Export ordinal index ${ordIdx} >= NumberOfFunctions ${numberOfFunctions}`);
      }
      namedIndices.add(ordIdx);
      const nameMap = mapRvaToOffset(nameRva, 1, sections, sizeOfHeaders, bytes.length, `export name[${i}]`);
      const name = readCString(bytes, nameMap.offset, nameMap.maxEnd, `export name[${i}]`);
      const funcRva = view.getUint32(eatMap!.offset + ordIdx * 4, true);
      let forwarder: string | null = null;
      if (funcRva >= exportDir.rva && funcRva < exportEnd) {
        const fwdMap = mapRvaToOffset(funcRva, 1, sections, sizeOfHeaders, bytes.length, `export forwarder ${name}`);
        forwarder = readCString(bytes, fwdMap.offset, fwdMap.maxEnd, `export forwarder ${name}`);
      }
      exports.push({ name, ordinal: ordinalBase + ordIdx, rva: funcRva, forwarder });
    }

    for (let j = 0; j < numberOfFunctions; j++) {
      if (namedIndices.has(j)) continue;
      const funcRva = view.getUint32(eatMap!.offset + j * 4, true);
      if (funcRva === 0) continue;
      let forwarder: string | null = null;
      if (funcRva >= exportDir.rva && funcRva < exportEnd) {
        const fwdMap = mapRvaToOffset(funcRva, 1, sections, sizeOfHeaders, bytes.length, `export forwarder #${ordinalBase + j}`);
        forwarder = readCString(bytes, fwdMap.offset, fwdMap.maxEnd, `export forwarder #${ordinalBase + j}`);
      }
      exports.push({ name: null, ordinal: ordinalBase + j, rva: funcRva, forwarder });
    }
  }

  return {
    format: "PE32+",
    machine: "AMD64",
    machineCode: machine,
    imageBase: `0x${imageBase.toString(16)}`,
    sizeOfImage,
    sizeOfHeaders,
    sections,
    imports,
    delayImports,
    exports,
  };
}
