import type { HandlerDeps } from "./types.js";
import type { VerifyStringUsageArgs } from "../schemas/tools.js";
import { validateFilePath } from "../security/blocklist.js";
import { formatResponse, formatError } from "../response.js";
import { REMnuxError } from "../errors/remnux-error.js";
import { toREMnuxError } from "../errors/error-mapper.js";
import { resolveSamplePath } from "../utils/resolve-sample-path.js";
import { checkFileExists } from "../utils/check-file-exists.js";
import { looksObscured } from "./check-behavior-prerequisites.js";
import {
  parseR2Strings,
  parseR2Sections,
  parseR2Functions,
  parseR2XrefsCounted,
  isJsonArray,
  jsonArrayLength,
  splitMarkedR2Output,
  R2_MARKERS,
  type R2Xref,
} from "../parsers/r2.js";
import { selectMatches, classifyMatch, type ClassifyContext, type MatchGroup } from "../analysis/string-usage.js";
import { IL_LDSTR_SCRIPT, ilFilterFragment, parseIlLdstr, type IlScan } from "../analysis/il-string-refs.js";

const BASIS =
  "Static string enumeration (radare2 izj) plus code cross-reference analysis (aa; aar; axt, with ESIL emulation " +
  "(aae) added for non-x86 code, and relocations applied for object files). 'referenced_from_code' " +
  "means an instruction references the string; 'no_code_xrefs_detected' is a complete-analysis null result and is " +
  "NOT proof the string is unused; 'unknown' means analysis was incomplete/unreliable (packed, timed out, version " +
  "drift) and is never a negative. This is a static check — confirm runtime behavior dynamically.";

/** Base, non-interactive, hermetic r2 invocation flags. */
const R2_FLAGS = ["-2", "-q", "-N", "-e", "scr.color=0", "-e", "log.quiet=true"];

/** Total distinct string addresses fed to the (expensive) xref pass. */
const VADDR_CAP = 40;

/**
 * Whether the standard analysis needs ESIL emulation (aae) to resolve string references.
 * `arch` is radare2's own `iIj` arch field (x86, arm, mips, ppc, riscv, cil...), so the
 * decision follows the code radare2 will analyze. It is not read from the `file` output,
 * which starts with the sample's path, so a name like `bot.x86_64` would steer it, and it
 * would list both slices of a universal Mach-O.
 * x86 code loads a string's address with one instruction (an absolute or RIP-relative
 * operand), which `aar` resolves. ARM, MIPS, PowerPC, RISC-V and similar architectures build
 * the address from two instructions (adrp + add, lui + addiu), which only emulation resolves.
 * On an arm64 PE, `aa; aar` found a code xref for 1 of 481 strings and `aa; aar; aae` for 53;
 * the ones inspected were `add xN, xM, str.X` address loads. x86 is left on `aa; aar` on
 * purpose: on an x86-64 PE, `aae` raised the strings with a code xref from 44 to 48, and at
 * least one addition was an emulation artifact (`and dword [rbx + 0x24], 0` counted as a
 * string reference), which would become a false `referenced_from_code` result. Emulation
 * can produce such artifacts on any architecture; off x86 that risk is accepted, because
 * without emulation the check misses nearly every reference. An unknown arch (iIj failed)
 * gets emulation too, since skipping it can produce a false "no code xrefs" result.
 */
export function needsEmulation(arch: string | undefined): boolean {
  return arch !== "x86";
}

/** What radare2 reports about the file (`iIj`); fields are undefined when unreadable. */
export interface R2BinInfo {
  arch?: string;
  bits?: number;
  bintype?: string;
  /** radare2's own verdict that the file holds code (true for PE, ELF, COFF; absent for raw data). */
  havecode?: boolean;
  /** For an ELF, the header's e_type from `ihj`: 1 relocatable (object), 2 executable, 3 shared. */
  elfType?: number;
}

async function readR2Info(connector: HandlerDeps["connector"], filePath: string): Promise<R2BinInfo> {
  try {
    const r = await connector.execute(["r2", ...R2_FLAGS, "-c", "iIj", filePath], { timeout: 30000 });
    const d = JSON.parse(r.stdout || "") as Record<string, unknown>;
    const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : undefined);
    const info: R2BinInfo = {
      arch: str(d.arch),
      bits: typeof d.bits === "number" ? d.bits : undefined,
      bintype: str(d.bintype),
      havecode: d.havecode === true ? true : undefined,
    };
    if (info.bintype === "elf") info.elfType = await readElfType(connector, filePath);
    return info;
  } catch {
    return {};
  }
}

/**
 * The ELF header's e_type, as radare2's `ihj` lists it (an entry named "Type"). This tells an
 * object file from an executable whatever `file` printed; iIj does not report it.
 */
async function readElfType(connector: HandlerDeps["connector"], filePath: string): Promise<number | undefined> {
  try {
    const r = await connector.execute(["r2", ...R2_FLAGS, "-c", "ihj", filePath], { timeout: 30000 });
    const rows = JSON.parse(r.stdout || "") as unknown;
    if (!Array.isArray(rows)) return undefined;
    const row = rows.find((x) => x && typeof x === "object" && (x as { name?: unknown }).name === "Type") as
      | { value?: unknown }
      | undefined;
    return typeof row?.value === "number" ? row.value : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Whether the file is a .NET assembly. radare2 reports managed code as arch `cil`; `file`
 * says "Mono/.Net assembly". Either is enough, since radare2's verdict on the IL is the thing
 * this routes around.
 */
export function isManagedAssembly(info: R2BinInfo, fileType: string): boolean {
  return info.arch === "cil" || /Mono\/\.Net assembly/i.test(fileType);
}

/**
 * Whether the file is an object file (COFF `.obj`, such as a Beacon Object File, or an ELF
 * `.o`/`.ko`). Its code refers to strings through relocations, which radare2 resolves only
 * with `bin.relocs.apply=true`: without it, `axt` found no reference to a string the code
 * loads in both an x86-64 COFF object and an arm64 ELF object.
 */
export function isObjectFile(info: R2BinInfo, fileType: string): boolean {
  if (info.bintype === "elf" && info.elfType !== undefined) return info.elfType === 1;
  return info.bintype === "coff" || /COFF object file|\bELF\b.*\brelocatable\b/i.test(fileType);
}

/**
 * Object-file formats for which radare2 6.2.4 was shown to apply relocations correctly: each
 * of two strings in one section, the second at a non-zero offset, resolved to the right
 * string. Not listed, so not analyzed: arm64 COFF (no reference resolved at all) and i386
 * COFF, where radare2 drops the DIR32 addend and points every reference at the section start,
 * which would credit the wrong string and miss the right one.
 */
const RELOCS_RESOLVED = new Set(["coff/x86/64", "elf/arm/64", "elf/x86/64"]);

export function objectRelocsResolved(info: R2BinInfo): boolean {
  return RELOCS_RESOLVED.has(`${info.bintype}/${info.arch}/${info.bits}`);
}

const MANAGED_BASIS =
  "For a .NET assembly, ILSpy's IL (ilspycmd --ilcode) is searched for ldstr instructions that load the string. " +
  "radare2 cannot answer this for IL, which loads strings by metadata token rather than by address. " +
  "'referenced_from_code' names each method that loads the string; xref_sources[].from is the IL offset " +
  "within that method.";

const NOTE_MANAGED_NO_LDSTR =
  "No method's IL loads this exact string with ldstr (ilspycmd --ilcode). This is NOT evidence the string is " +
  "unused. Type, method, and field names, attribute values, and resources are not loaded by ldstr, and an " +
  "obfuscator can decrypt strings at runtime so the plain text never appears in IL. Confirm with a decompiled " +
  "view (ilspycmd) or dynamic analysis.";

/** verify_string_usage for a .NET assembly: ldstr instructions in ILSpy's IL. */
async function verifyManaged(
  deps: HandlerDeps,
  args: VerifyStringUsageArgs,
  filePath: string,
  fileType: string,
  groups: MatchGroup[],
  matchesTruncated: boolean,
  obscured: boolean,
  startTime: number,
) {
  let scan: IlScan | undefined;
  let exitCode: number | undefined;
  let truncatedOutput = false;
  try {
    const r = await deps.connector.execute(
      ["bash", "-c", IL_LDSTR_SCRIPT, "verify_string_usage", filePath, ilFilterFragment(args.query)],
      { timeout: 180000 },
    );
    exitCode = r.exitCode;
    truncatedOutput = (r.stdout || "").includes("[OUTPUT TRUNCATED");
    scan = parseIlLdstr(r.stdout || "");
  } catch {
    /* timeout -> unknown below */
  }
  const ilspyMissing = exitCode === 127;
  // A method body ILSpy could not read, or an ldstr whose #US token it could not resolve, may
  // be exactly where the string is loaded, so either one leaves the scan incomplete.
  const complete =
    !!scan && exitCode === 0 && scan.complete && scan.methodCount > 0 && !truncatedOutput &&
    scan.unreadableBodies === 0 && scan.unresolvedLdstr === 0;
  const ctx: ClassifyContext = { isCodeFile: true, fileType, schemaKnown: !!scan?.complete, analysisComplete: complete, obscured };
  const matches = groups.map((g) => {
    const xrefs: R2Xref[] = (scan?.refs ?? [])
      .filter((ref) => ref.value === g.value)
      .map((ref) => ({ from: ref.ilOffset, type: "ldstr", fcnName: ref.method || undefined, opcode: ref.instruction }));
    const m = classifyMatch(g, xrefs, [], ctx);
    if (m.xref_status === "no_code_xrefs_detected") m.note = NOTE_MANAGED_NO_LDSTR;
    return m;
  });
  return formatResponse(
    "verify_string_usage",
    {
      file: args.file, query: args.query, file_type: fileType, is_code_file: true, engine: "ilspycmd",
      managed_assembly: true, packer_detected: obscured, analysis_complete: complete,
      ...(scan ? { methods_scanned: scan.methodCount } : { timed_out: true }),
      ...(scan?.unreadableBodies ? { unreadable_method_bodies: scan.unreadableBodies } : {}),
      ...(scan?.unresolvedLdstr ? { unresolved_ldstr: scan.unresolvedLdstr } : {}),
      ...(ilspyMissing
        ? { note: "ilspycmd is unavailable on this system, so the IL could not be searched. Status is UNKNOWN, not a 'no xref' result." }
        : scan?.complete && scan.methodCount === 0 && exitCode === 0
          ? {
              note:
                "ILSpy printed no methods for this assembly, so there was no IL to search. The assembly may hold only " +
                "metadata and resources (monodis --method lists its method table), or ILSpy could not read it. " +
                "Status is UNKNOWN, not a 'no xref' result.",
            }
          : {}),
      basis: MANAGED_BASIS, match_count: groups.length, matches_truncated: matchesTruncated, matches,
    },
    startTime,
  );
}

export async function handleVerifyStringUsage(deps: HandlerDeps, args: VerifyStringUsageArgs) {
  const startTime = Date.now();
  try {
    const { connector, config } = deps;

    if (!args.query) {
      return formatError(
        "verify_string_usage",
        new REMnuxError("A non-empty 'query' string is required.", "INVALID_ARGUMENT", "validation", "Pass the string to look for."),
        startTime,
      );
    }

    if (!config.noSandbox) {
      const validation = validateFilePath(args.file, config.samplesDir);
      if (!validation.safe) {
        return formatError(
          "verify_string_usage",
          new REMnuxError(validation.error || "Invalid file path", "INVALID_PATH", "validation", "Use a relative path within the samples directory"),
          startTime,
        );
      }
    }

    const { filePath } = resolveSamplePath(args.file, config.samplesDir, config.mode);
    const fileError = await checkFileExists(connector, filePath);
    if (fileError) return formatError("verify_string_usage", fileError, startTime);

    let fileType = "";
    try {
      // -b omits the path, so the sample's name cannot add words such as "executable" or
      // "relocatable" to the type the checks below read.
      const r = await connector.execute(["file", "-b", filePath], { timeout: 30000 });
      fileType = r.stdout?.trim() ?? "";
    } catch (error) {
      const mapped = toREMnuxError(error, config.mode);
      if (mapped.code === "CONNECTION_FAILED") return formatError("verify_string_usage", mapped, startTime);
    }
    // When the `file` probe failed or returned nothing, do NOT assert this is a
    // non-code file: that would fall through to a confident "not an executable, no
    // code references" — a false negative on what may be a real executable. Treat an
    // unknown type as code-capable so the r2 xref pass runs and the
    // schemaKnown/analysisComplete gating downgrades to UNKNOWN if analysis is degraded.
    const fileTypeKnown = fileType.trim() !== "";
    const fileSaysCode = fileTypeKnown
      ? /\bPE32\+?\b|\bELF\b|Mach-O|MS Windows|executable|COFF object file/i.test(fileType)
      : true;

    // Pass 1 — enumerate strings (cheap, no analysis). Try izj (mapped sections),
    // fall back to izzj (whole file). r2 absence is detected here.
    let r2Available = true;
    let strings = parseR2Strings("");
    // Set when the string list the answer rests on was not a complete JSON array (cut short by
    // the connector's output cap, or an error), so "not found" would be unfounded.
    let stringScanFailed = false;
    try {
      const r = await connector.execute([...["r2"], ...R2_FLAGS, "-c", "izj", filePath], { timeout: 30000 });
      if (r.exitCode === 127 || /not found|No such file/i.test(r.stderr || "")) {
        r2Available = false;
      } else {
        strings = parseR2Strings(r.stdout || "");
        if (strings.length === 0) {
          const rz = await connector.execute([...["r2"], ...R2_FLAGS, "-c", "izzj", filePath], { timeout: 30000 });
          strings = parseR2Strings(rz.stdout || "");
          stringScanFailed = rz.exitCode !== 0 || !isJsonArray((rz.stdout || "").trim());
        }
      }
    } catch {
      r2Available = false;
    }

    if (!r2Available) {
      return formatResponse(
        "verify_string_usage",
        {
          file: args.file, query: args.query, file_type: fileType, engine: "radare2", engine_available: false, basis: BASIS,
          match_count: 0, matches: [],
          note: "radare2 is unavailable on this system; string cross-reference analysis could not run. Status is UNKNOWN — not a 'no xref' result.",
        },
        startTime,
      );
    }

    const maxMatches = args.max_matches ?? 50;
    const info = await readR2Info(connector, filePath);
    const managed = isManagedAssembly(info, fileType);
    // radare2 parsing the file as code also counts, so a format that `file` does not recognize
    // is not dismissed as data.
    const isCodeFile = fileSaysCode || info.havecode === true || managed;
    let { groups, truncated } = selectMatches(strings, args.query, maxMatches);
    // In a .NET assembly izj lists the #US heap (the strings ldstr loads) but not the metadata
    // heaps, where a constant or attribute value lives, so a string the file does contain would
    // be reported as absent. The IL check matches by value, not address, so a whole-file izzj
    // match serves it as well.
    if (groups.length === 0 && managed) {
      try {
        const rz = await connector.execute([...["r2"], ...R2_FLAGS, "-c", "izzj", filePath], { timeout: 30000 });
        const out = (rz.stdout || "").trim();
        stringScanFailed = rz.exitCode !== 0 || !isJsonArray(out);
        ({ groups, truncated } = selectMatches(parseR2Strings(out), args.query, maxMatches));
      } catch {
        stringScanFailed = true;
      }
    }

    if (groups.length === 0) {
      return formatResponse(
        "verify_string_usage",
        {
          file: args.file, query: args.query, file_type: fileType, is_code_file: isCodeFile, engine: "radare2", basis: BASIS,
          match_count: 0, matches: [],
          ...(stringScanFailed ? { string_scan_complete: false } : {}),
          note: stringScanFailed
            ? "The query was not among the strings radare2 listed (izj), and the whole-file scan (izzj) did not complete, so whether the file contains it is unknown."
            : "The query was not found among this file's strings (radare2 izj/izzj). It is not embedded as a contiguous string — it could still be built at runtime or stored encoded/obfuscated.",
        },
        startTime,
      );
    }

    // Non-code file: nothing can reference the string in code.
    if (!isCodeFile) {
      const ctx: ClassifyContext = { isCodeFile: false, fileType, schemaKnown: false, analysisComplete: false, obscured: false };
      const matches = groups.map((g) => classifyMatch(g, [], [], ctx));
      return formatResponse(
        "verify_string_usage",
        { file: args.file, query: args.query, file_type: fileType, is_code_file: false, engine: "radare2", basis: BASIS, match_count: groups.length, matches_truncated: truncated, matches },
        startTime,
      );
    }

    // Detect packing (reused from check_behavior_prerequisites) — a gate for the invariant.
    let obscured = false;
    try {
      const d = await connector.execute(["diec", "-j", filePath], { timeout: 60000 });
      obscured = looksObscured(d.stdout || "");
    } catch {
      /* best effort */
    }

    // Select the groups we can afford to xref (bounded), keeping every classified
    // group fully covered so a non-queried vaddr is never read as a negative.
    const queried = new Set<number>();
    const groupsToClassify: typeof groups = [];
    for (const g of groups) {
      const vs = g.vaddrs.map((v) => v.vaddr);
      if (queried.size + vs.length > VADDR_CAP && groupsToClassify.length > 0) break;
      vs.forEach((v) => queried.add(v));
      groupsToClassify.push(g);
    }
    const matchesTruncated = truncated || groupsToClassify.length < groups.length;

    if (managed) {
      return verifyManaged(deps, args, filePath, fileType, groupsToClassify, matchesTruncated, obscured, startTime);
    }
    const objectFile = isObjectFile(info, fileType);
    // An ELF whose header type could not be read might be an object file whose relocations
    // were not applied, so it gives no negative either.
    const relocsResolved = objectFile ? objectRelocsResolved(info) : !(info.bintype === "elf" && info.elfType === undefined);
    // An object file whose relocations radare2 does not apply correctly yields wrong positives
    // as well as missing ones, so it is not analyzed: every match is unknown.
    if (objectFile && !relocsResolved) {
      const ctx: ClassifyContext = { isCodeFile: true, fileType, schemaKnown: false, analysisComplete: false, obscured };
      return formatResponse(
        "verify_string_usage",
        {
          file: args.file, query: args.query, file_type: fileType, is_code_file: true, engine: "radare2",
          packer_detected: obscured, analysis_complete: false, object_file: true, relocations_resolved: false,
          note:
            `radare2 does not apply relocations correctly in ${info.bintype ?? "this"} object files for ${info.arch ?? "this"}` +
            `${info.bits ? `/${info.bits}` : ""} code, so its cross-references could credit the wrong string. Every match is ` +
            "reported as unknown. Check the relocation table (r2 -c irj) for entries that target the string's section.",
          basis: BASIS, match_count: groupsToClassify.length, matches_truncated: matchesTruncated,
          matches: groupsToClassify.map((g) => classifyMatch(g, [], [], ctx)),
        },
        startTime,
      );
    }

    // Pass 2 — one analyzed session: version, sections, functions, per-vaddr xrefs.
    const deep = args.depth === "deep";
    const analysisCmd = deep ? "aaa" : needsEmulation(info.arch) ? "aa; aar; aae" : "aa; aar";
    const parts = ["?V", analysisCmd, `?e ${R2_MARKERS.sections}`, "iSj", `?e ${R2_MARKERS.functions}`, "aflj"];
    for (const v of queried) {
      const h = "0x" + v.toString(16);
      parts.push(`?e ${R2_MARKERS.xref} ${h}`, `axtj @ ${h}`);
    }
    const soft = deep ? 60 : 20;
    let split: ReturnType<typeof splitMarkedR2Output> | undefined;
    // A normal run exits 0. A non-zero exit (radare2 crashed partway, as a malformed sample
    // can make it) means the output may stop before some xref blocks, so no negative is allowed.
    let exitOk = false;
    try {
      const relocFlags = objectFile ? ["-e", "bin.relocs.apply=true"] : [];
      const r = await connector.execute(
        [...["r2"], ...R2_FLAGS, ...relocFlags, "-e", `anal.timeout=${soft}`, "-c", parts.join("; "), filePath],
        { timeout: deep ? 120000 : 45000 },
      );
      exitOk = r.exitCode === 0;
      split = splitMarkedR2Output(r.stdout || "");
    } catch {
      /* timeout / kill → unknown below */
    }

    if (!split) {
      const ctx: ClassifyContext = { isCodeFile: true, fileType, schemaKnown: false, analysisComplete: false, obscured };
      const matches = groupsToClassify.map((g) => classifyMatch(g, [], [], ctx));
      return formatResponse(
        "verify_string_usage",
        { file: args.file, query: args.query, file_type: fileType, is_code_file: true, engine: "radare2", packer_detected: obscured, analysis_complete: false, timed_out: true, basis: BASIS, match_count: groupsToClassify.length, matches_truncated: matchesTruncated, matches },
        startTime,
      );
    }

    const sections = parseR2Sections(split.sectionsJson);
    const functions = parseR2Functions(split.functionsJson);
    const ctx: ClassifyContext = {
      isCodeFile: true,
      fileType,
      // Section data that is not a JSON array, an entry the parser had to drop (no address), or
      // a section without a permission string or a size leaves "is this xref from code?"
      // unanswerable.
      schemaKnown:
        !!split.version &&
        jsonArrayLength(split.sectionsJson) === sections.length &&
        sections.every((sec) => sec.layoutKnown),
      // Every queried address must have its axtj block: a block that is missing or empty means
      // the output stopped early, so the run as a whole does not count as complete.
      // An object file whose relocations radare2 does not apply can lack an xref only because
      // the reference sits in an unapplied relocation.
      analysisComplete:
        relocsResolved &&
        exitOk &&
        !split.truncated &&
        functions.length > 0 &&
        [...queried].every((v) => (split!.xrefsByVaddr.get("0x" + v.toString(16)) ?? "").trim() !== ""),
      obscured,
    };

    const matches = groupsToClassify.map((g) => {
      const xrefs: R2Xref[] = [];
      let rawAnomaly = false;
      for (const v of g.vaddrs) {
        const raw = split!.xrefsByVaddr.get("0x" + v.vaddr.toString(16));
        // axtj prints "[]" when nothing references the address, so a missing or empty block
        // means the output stopped early: this address was never answered.
        if (raw === undefined || raw.trim() === "") {
          rawAnomaly = true;
          continue;
        }
        const { xrefs: parsed, dropped } = parseR2XrefsCounted(raw);
        const t = raw.trim();
        // An unreadable entry, or output that is not "[]" yet parsed to nothing, may have been
        // the code reference, so a missing one is unknown rather than a negative.
        if (dropped > 0 || (parsed.length === 0 && t !== "[]")) rawAnomaly = true;
        xrefs.push(...parsed);
      }
      return classifyMatch(g, xrefs, sections, ctx, rawAnomaly);
    });

    return formatResponse(
      "verify_string_usage",
      {
        file: args.file, query: args.query, file_type: fileType, is_code_file: true, engine: "radare2",
        r2_version: split.version, packer_detected: obscured, analysis_complete: ctx.analysisComplete,
        ...(objectFile ? { object_file: true, relocations_resolved: true } : {}),
        basis: BASIS, match_count: groupsToClassify.length, matches_truncated: matchesTruncated, matches,
      },
      startTime,
    );
  } catch (error) {
    return formatError("verify_string_usage", toREMnuxError(error, deps.config.mode), startTime);
  }
}
