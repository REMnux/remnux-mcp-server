import { describe, it, expect, vi } from "vitest";
import { handleVerifyStringUsage, needsEmulation } from "../verify-string-usage.js";
import { createMockDeps, ok, fail, parseEnvelope } from "./helpers.js";
import { R2_MARKERS } from "../../parsers/r2.js";
import type { HandlerDeps } from "../types.js";

const PE = "/samples/x.exe: PE32 executable (GUI) Intel 80386, for MS Windows";
const STR_VADDR = 0x402048;

function izj() {
  return JSON.stringify([{ vaddr: STR_VADDR, section: ".rdata", type: "ascii", string: "secret-marker" }]);
}
/** Build the marked Pass-2 stdout with a given xref array for the queried vaddr. */
function pass2(xrefsJson: string, opts: { version?: boolean } = {}) {
  return [
    opts.version === false ? "" : "radare2 6.1.6 +1 abi:107 @ linux-x86_64",
    R2_MARKERS.sections,
    '[{"name":".text","vaddr":4096,"vsize":512,"perm":"-r-x"},{"name":".rdata","vaddr":8192,"vsize":4096,"perm":"-r--"}]',
    R2_MARKERS.functions,
    '[{"addr":4150,"name":"main","size":20}]',
    `${R2_MARKERS.xref} 0x${STR_VADDR.toString(16)}`,
    xrefsJson,
  ].join("\n");
}
const CODE_XREF = '[{"from":4198,"type":"STRN","fcn_addr":4150,"fcn_name":"main","opcode":"lea rax, str.secret"}]';

function mockConn(
  deps: HandlerDeps,
  opts: {
    fileType?: string; izjOut?: string; diecOut?: string; pass2Out?: string; pass2Exit?: number; r2Missing?: boolean;
    /** stdout of `r2 -c iIj`; defaults to an x86 PE, as radare2 reports one. */
    iIjOut?: string;
    /** stdout and exit code of the ilspycmd IL scan (the `bash -c` call). */
    ilOut?: string;
    ilExit?: number;
    /** stdout and exit code of `r2 -c izzj` when it should differ from izj. */
    izzjOut?: string;
    izzjExit?: number;
    /** stdout of `r2 -c ihj` (ELF header fields). */
    ihjOut?: string;
  },
) {
  vi.mocked(deps.connector.execute).mockImplementation(async (cmd) => {
    const c = cmd as string[];
    if (c[0] === "test") return ok("", 0);
    if (c[0] === "bash") return ok(opts.ilOut ?? "END\t0", opts.ilExit ?? 0);
    if (c[0] === "file") return ok(opts.fileType ?? PE);
    if (c[0] === "diec") return ok(opts.diecOut ?? "{}");
    if (c[0] === "r2") {
      if (opts.r2Missing) return fail("r2: not found", 127);
      const cIdx = c.indexOf("-c");
      const sub = c[cIdx + 1];
      if (sub === "izzj" && opts.izzjOut !== undefined) return ok(opts.izzjOut, opts.izzjExit ?? 0);
      if (sub === "izj" || sub === "izzj") return ok(opts.izjOut ?? izj());
      if (sub === "ihj" && opts.ihjOut !== undefined) return ok(opts.ihjOut);
      if (sub === "iIj") return ok(opts.iIjOut ?? JSON.stringify({ arch: "x86", bits: 32, bintype: "pe" }));
      return ok(opts.pass2Out ?? pass2("[]"), opts.pass2Exit ?? 0); // the analyzed pass
    }
    return ok("");
  });
}

describe("verify_string_usage", () => {
  it("referenced_from_code when an instruction references the string", async () => {
    const deps = createMockDeps();
    mockConn(deps, { pass2Out: pass2(CODE_XREF) });
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
    expect(env.success).toBe(true);
    expect(env.data.matches[0].xref_status).toBe("referenced_from_code");
    expect(env.data.matches[0].xref_sources[0].fcn).toBe("main");
  });

  describe("ESIL emulation for non-x86 code", () => {
    const iIj = (arch: string, bits = 64) => JSON.stringify({ arch, bits, bintype: "elf" });

    /** The analysis commands of the analyzed pass (the r2 call that is not izj, izzj or iIj). */
    async function analysisPassFor(
      opts: { fileType?: string; iIjOut?: string },
      depth?: "standard" | "deep",
    ): Promise<string> {
      const deps = createMockDeps();
      mockConn(deps, opts);
      await handleVerifyStringUsage(deps, { file: "x.bin", query: "secret-marker", depth });
      const r2Calls = vi.mocked(deps.connector.execute).mock.calls
        .map(([cmd]) => cmd as string[])
        .filter((c) => c[0] === "r2")
        .map((c) => c[c.indexOf("-c") + 1])
        .filter((sub) => !["izj", "izzj", "iIj", "ihj"].includes(sub));
      expect(r2Calls).toHaveLength(1);
      return r2Calls[0];
    }

    // radare2 6.2.4's iIj arch values, measured on REMnux: x86 for i386 and x86-64 PEs,
    // arm for arm64 ELF and PE files. A .NET assembly (cil) takes the IL path instead.
    it("x86 keeps the plain aa; aar pass", async () => {
      for (const bits of [32, 64]) {
        expect(needsEmulation("x86")).toBe(false);
        const cmd = await analysisPassFor({ iIjOut: iIj("x86", bits) });
        expect(cmd).toContain("aa; aar;");
        expect(cmd).not.toContain("aae");
      }
    });

    it("non-x86 adds aae, which resolves two-instruction address loads", async () => {
      for (const arch of ["arm", "mips", "ppc", "riscv"]) {
        expect(needsEmulation(arch), arch).toBe(true);
        expect(await analysisPassFor({ iIjOut: iIj(arch) }), arch).toContain("aa; aar; aae;");
      }
    });

    it("follows radare2's arch, not the file output, which carries the sample's path", async () => {
      const fileType = "/home/remnux/files/samples/bot.x86_64: ELF 64-bit LSB executable, ARM aarch64";
      expect(await analysisPassFor({ fileType, iIjOut: iIj("arm") })).toContain("aa; aar; aae;");
    });

    it("an unreadable arch gets emulation rather than risking a false negative", async () => {
      expect(needsEmulation(undefined)).toBe(true);
      for (const iIjOut of ["", "not json", "{}", JSON.stringify({ arch: "" })]) {
        expect(await analysisPassFor({ iIjOut }), iIjOut).toContain("aa; aar; aae;");
      }
    });

    it("deep stays aaa on every architecture", async () => {
      for (const arch of ["x86", "arm"]) {
        const cmd = await analysisPassFor({ iIjOut: iIj(arch) }, "deep");
        expect(cmd).toContain("aaa;");
        expect(cmd).not.toContain("aar");
      }
    });
  });

  describe("partial analysis output never yields a negative", () => {
    it("a non-zero radare2 exit makes a missing xref unknown", async () => {
      const deps = createMockDeps();
      mockConn(deps, { pass2Out: pass2("[]"), pass2Exit: 139 });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.analysis_complete).toBe(false);
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("output that stops before the xref block is unknown, not no_code_xrefs_detected", async () => {
      const deps = createMockDeps();
      const cut = pass2("[]").split(`${R2_MARKERS.xref} `)[0]; // version, sections, functions only
      mockConn(deps, { pass2Out: cut });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("output that stops after the first of two xref blocks makes the whole run incomplete", async () => {
      const deps = createMockDeps();
      const second = 0x402100;
      const izjTwo = JSON.stringify([
        { vaddr: STR_VADDR, section: ".rdata", type: "ascii", string: "secret-marker-one" },
        { vaddr: second, section: ".rdata", type: "ascii", string: "secret-marker-two" },
      ]);
      // Blocks for the first address only; the second never arrives.
      mockConn(deps, { izjOut: izjTwo, pass2Out: pass2("[]") });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.match_count).toBe(2);
      expect(env.data.analysis_complete).toBe(false);
      for (const m of env.data.matches) expect(m.xref_status, m.value).toBe("unknown");
    });

    it("an empty xref block is unknown", async () => {
      const deps = createMockDeps();
      mockConn(deps, { pass2Out: pass2("") });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("a code xref still counts when radare2 exits non-zero afterwards", async () => {
      const deps = createMockDeps();
      mockConn(deps, { pass2Out: pass2(CODE_XREF), pass2Exit: 139 });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("referenced_from_code");
    });
  });

  it("no_code_xrefs_detected when analysis is complete and there is no code xref", async () => {
    const deps = createMockDeps();
    mockConn(deps, { pass2Out: pass2("[]") });
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
    expect(env.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
    expect(env.data.matches[0].note).toContain("This is NOT evidence the string is unused");
  });

  it("packed binary + no xref → unknown, not a false negative (the invariant, end to end)", async () => {
    const deps = createMockDeps();
    mockConn(deps, { diecOut: JSON.stringify({ detects: [{ values: [{ name: "UPX", type: "Packer" }] }] }), pass2Out: pass2("[]") });
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
    expect(env.data.packer_detected).toBe(true);
    expect(env.data.matches[0].xref_status).toBe("unknown");
  });

  it("reports engine_available=false when radare2 is missing (string presence not faked as a negative)", async () => {
    const deps = createMockDeps();
    mockConn(deps, { r2Missing: true });
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
    expect(env.data.engine_available).toBe(false);
  });

  it("data_only for a non-code file", async () => {
    const deps = createMockDeps();
    mockConn(deps, { fileType: "/samples/x.bin: data", izjOut: izj() });
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.bin", query: "secret-marker" }));
    expect(env.data.is_code_file).toBe(false);
    expect(env.data.matches[0].xref_status).toBe("data_only");
  });

  it("UNKNOWN file type is code-capable, not a confident non-code verdict (H2 regression)", async () => {
    const deps = createMockDeps();
    // The `file` probe returned nothing (timeout/empty stdout); r2 still works and
    // finds a code xref. The handler must NOT short-circuit to data_only ("not an
    // executable, no code references") on a file whose type was never determined.
    mockConn(deps, { fileType: "", pass2Out: pass2(CODE_XREF) });
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
    expect(env.data.matches[0].xref_status).not.toBe("data_only");
    expect(env.data.matches[0].xref_status).toBe("referenced_from_code");
  });

  it("match_count 0 when the query is not present", async () => {
    const deps = createMockDeps();
    mockConn(deps, { izjOut: "[]" });
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "absent" }));
    expect(env.data.match_count).toBe(0);
  });

  it("errors when query is missing", async () => {
    const deps = createMockDeps();
    mockConn(deps, {});
    const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "" }));
    expect(env.success).toBe(false);
  });

  describe(".NET assemblies are checked in IL, not by radare2", () => {
    const NET = "PE32 executable (GUI) Intel 80386 Mono/.Net assembly, for MS Windows, 3 sections";
    const CIL = JSON.stringify({ arch: "cil", bits: 64, bintype: "pe" });
    const ldstr = (value: string, method = "  void Run () cil managed") =>
      `L\tApp.Worker\t${method}\t    IL_000a: ldstr "${value}"`;

    function r2AnalysisCalls(deps: HandlerDeps): string[][] {
      return vi.mocked(deps.connector.execute).mock.calls
        .map(([cmd]) => cmd as string[])
        .filter((c) => c[0] === "r2" && !["izj", "izzj", "iIj", "ihj"].includes(c[c.indexOf("-c") + 1]));
    }

    it("an ldstr of the string is referenced_from_code, naming the method", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut: [ldstr("secret-marker"), "END\t12"].join("\n") });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.engine).toBe("ilspycmd");
      expect(env.data.managed_assembly).toBe(true);
      expect(env.data.matches[0].xref_status).toBe("referenced_from_code");
      expect(env.data.matches[0].xref_sources[0].fcn).toBe("App.Worker::Run");
      expect(env.data.matches[0].xref_sources[0].from).toBe("0xa");
      expect(r2AnalysisCalls(deps)).toHaveLength(0);
    });

    it("no ldstr after a complete scan is no_code_xrefs_detected with the IL note", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut: [ldstr("secret-marker-other"), "END\t12"].join("\n") });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.analysis_complete).toBe(true);
      expect(env.data.methods_scanned).toBe(12);
      expect(env.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
      expect(env.data.matches[0].note).toContain("ldstr");
    });

    it("a string outside the #US heap is found by the whole-file scan, not reported absent", async () => {
      const deps = createMockDeps();
      const usOnly = JSON.stringify([{ vaddr: STR_VADDR, section: ".text", type: "utf16le", string: "unrelated" }]);
      const whole = JSON.stringify([{ vaddr: 0x402300, section: ".text", type: "utf16le", string: "secret-marker-const" }]);
      mockConn(deps, { fileType: NET, iIjOut: CIL, izjOut: usOnly, izzjOut: whole, ilOut: "END\t4" });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.match_count).toBe(1);
      expect(env.data.matches[0].value).toBe("secret-marker-const");
      expect(env.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
    });

    it("a native file keeps izj's answer when the query is absent", async () => {
      const deps = createMockDeps();
      const usOnly = JSON.stringify([{ vaddr: STR_VADDR, section: ".rdata", type: "ascii", string: "unrelated" }]);
      const whole = JSON.stringify([{ vaddr: 0x402300, section: ".rsrc", type: "ascii", string: "secret-marker-const" }]);
      mockConn(deps, { izjOut: usOnly, izzjOut: whole });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.match_count).toBe(0);
    });

    it("radare2's cil arch alone routes to IL, whatever file says", async () => {
      const deps = createMockDeps();
      mockConn(deps, { iIjOut: CIL, ilOut: [ldstr("secret-marker"), "END\t3"].join("\n") });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.engine).toBe("ilspycmd");
    });

    it("a scan that never finished, printed no methods, or failed is unknown", async () => {
      for (const [ilOut, ilExit] of [
        [ldstr("other"), 0], // no END line: output cut short
        ["END\t0", 0], // ILSpy printed no methods
        ["END\t12", 1], // ilspycmd failed
      ] as Array<[string, number]>) {
        const deps = createMockDeps();
        mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut, ilExit });
        const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
        expect(env.data.analysis_complete, ilOut).toBe(false);
        expect(env.data.matches[0].xref_status, ilOut).toBe("unknown");
      }
    });

    it("an assembly with no methods is unknown, with a note saying so", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut: "END\t0" });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.methods_scanned).toBe(0);
      expect(env.data.note).toContain("no methods");
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("an unreadable method body or unresolved ldstr token makes a missing ldstr unknown", async () => {
      for (const end of ["END\t12\t1\t0", "END\t12\t0\t3"]) {
        const deps = createMockDeps();
        mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut: [ldstr("other"), end].join("\n") });
        const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
        expect(env.data.analysis_complete, end).toBe(false);
        expect(env.data.matches[0].xref_status, end).toBe("unknown");
      }
    });

    it("reports the unreadable and unresolved counts, and a found ldstr still counts", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut: [ldstr("secret-marker"), "END\t12\t2\t1"].join("\n") });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.unreadable_method_bodies).toBe(2);
      expect(env.data.unresolved_ldstr).toBe(1);
      expect(env.data.matches[0].xref_status).toBe("referenced_from_code");
    });

    it("a failed whole-file string scan is not reported as the string being absent", async () => {
      for (const izzjOut of ["", "[{\"vaddr\":1", "radare2: error", '[{"vaddr":1,"string":"x"}\n\n[OUTPUT TRUNCATED - exceeded 10MB limit]']) {
        const deps = createMockDeps();
        const usOnly = JSON.stringify([{ vaddr: STR_VADDR, section: ".text", type: "utf16le", string: "unrelated" }]);
        mockConn(deps, { fileType: NET, iIjOut: CIL, izjOut: usOnly, izzjOut, ilOut: "END\t4" });
        const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
        expect(env.data.match_count, izzjOut).toBe(0);
        expect(env.data.string_scan_complete, izzjOut).toBe(false);
        expect(env.data.note, izzjOut).toContain("did not complete");
      }
    });

    it("a missing ilspycmd is reported, and the status is unknown", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut: "END\t0", ilExit: 127 });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.note).toContain("ilspycmd is unavailable");
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("a protector detected by diec makes a missing ldstr unknown", async () => {
      const deps = createMockDeps();
      mockConn(deps, {
        fileType: NET, iIjOut: CIL, ilOut: "END\t12",
        diecOut: JSON.stringify({ detects: [{ values: [{ name: "ConfuserEx", type: "Protector" }] }] }),
      });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("passes the path and query as arguments, never inside the script text", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: NET, iIjOut: CIL, ilOut: "END\t1" });
      await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" });
      const call = vi.mocked(deps.connector.execute).mock.calls.map(([c]) => c as string[]).find((c) => c[0] === "bash")!;
      expect(call[2]).not.toContain("secret-marker");
      expect(call[2]).not.toContain("x.exe");
      expect(call.slice(4)).toEqual([expect.stringContaining("x.exe"), "secret-marker"]);
    });
  });

  describe("object files: relocations", () => {
    const pass2Argv = (deps: HandlerDeps) =>
      vi.mocked(deps.connector.execute).mock.calls
        .map(([cmd]) => cmd as string[])
        .find((c) => c[0] === "r2" && !["izj", "izzj", "iIj", "ihj"].includes(c[c.indexOf("-c") + 1]))!;
    const COFF64 = "Intel amd64 COFF object file, not stripped, 2 sections, symbol offset=0xae, 3 symbols";

    it("a COFF object is code, not data_only, and radare2 applies its relocations", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: COFF64, iIjOut: JSON.stringify({ arch: "x86", bits: 64, bintype: "coff" }) });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.obj", query: "secret-marker" }));
      expect(env.data.is_code_file).toBe(true);
      expect(env.data.object_file).toBe(true);
      expect(env.data.relocations_resolved).toBe(true);
      expect(pass2Argv(deps)).toEqual(expect.arrayContaining(["bin.relocs.apply=true"]));
      expect(env.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
    });

    it("an ELF relocatable object gets relocations applied too", async () => {
      const deps = createMockDeps();
      mockConn(deps, {
        fileType: "ELF 64-bit LSB relocatable, ARM aarch64, version 1 (SYSV), not stripped",
        iIjOut: JSON.stringify({ arch: "arm", bits: 64, bintype: "elf" }),
      });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.o", query: "secret-marker" }));
      expect(env.data.object_file).toBe(true);
      expect(pass2Argv(deps)).toEqual(expect.arrayContaining(["bin.relocs.apply=true"]));
    });

    it("where radare2 does not resolve the relocations, a missing xref is unknown, with a note", async () => {
      const deps = createMockDeps();
      mockConn(deps, {
        fileType: "Aarch64 COFF object file, not stripped, 2 sections",
        iIjOut: JSON.stringify({ arch: "arm", bits: 64, bintype: "coff" }),
      });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.obj", query: "secret-marker" }));
      expect(env.data.relocations_resolved).toBe(false);
      expect(env.data.analysis_complete).toBe(false);
      expect(env.data.note).toContain("irj");
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("an object radare2 mis-relocates is not analyzed, so even an xref it reports is unknown", async () => {
      for (const [fileType, info] of [
        ["Intel 80386 COFF object file, not stripped", { arch: "x86", bits: 32, bintype: "coff" }],
        ["Aarch64 COFF object file, not stripped", { arch: "arm", bits: 64, bintype: "coff" }],
      ] as const) {
        const deps = createMockDeps();
        mockConn(deps, { fileType, iIjOut: JSON.stringify(info), pass2Out: pass2(CODE_XREF) });
        const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.obj", query: "secret-marker" }));
        expect(env.data.relocations_resolved, fileType).toBe(false);
        expect(env.data.matches[0].xref_status, fileType).toBe("unknown");
        const analyzed = vi.mocked(deps.connector.execute).mock.calls
          .map(([c]) => c as string[])
          .filter((c) => c[0] === "r2" && !["izj", "izzj", "iIj", "ihj"].includes(c[c.indexOf("-c") + 1]));
        expect(analyzed, fileType).toHaveLength(0);
      }
    });

    it("an ordinary executable gets no relocation flag and no object fields", async () => {
      const deps = createMockDeps();
      mockConn(deps, {});
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(pass2Argv(deps)).not.toEqual(expect.arrayContaining(["bin.relocs.apply=true"]));
      expect(env.data.object_file).toBeUndefined();
    });

    it("radare2 recognizing code overrides a `file` verdict of data", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: "data", iIjOut: JSON.stringify({ arch: "x86", bits: 64, bintype: "coff", havecode: true }) });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.obj", query: "secret-marker" }));
      expect(env.data.is_code_file).toBe(true);
      expect(env.data.matches[0].xref_status).not.toBe("data_only");
    });

    it("raw data that neither file nor radare2 calls code stays data_only", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: "data", iIjOut: JSON.stringify({ havecode: false }) });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.bin", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("data_only");
    });

    it("the ELF header's type decides object versus executable, whatever file printed", async () => {
      const elf = JSON.stringify({ arch: "x86", bits: 64, bintype: "elf", havecode: true });
      const object = createMockDeps();
      mockConn(object, { fileType: "data", iIjOut: elf, ihjOut: JSON.stringify([{ name: "Type", value: 1 }]) });
      const obj = parseEnvelope(await handleVerifyStringUsage(object, { file: "x", query: "secret-marker" }));
      expect(obj.data.object_file).toBe(true);
      expect(pass2Argv(object)).toEqual(expect.arrayContaining(["bin.relocs.apply=true"]));

      const exe = createMockDeps();
      mockConn(exe, { fileType: "data", iIjOut: elf, ihjOut: JSON.stringify([{ name: "Type", value: 2 }]) });
      const ex = parseEnvelope(await handleVerifyStringUsage(exe, { file: "x", query: "secret-marker" }));
      expect(ex.data.object_file).toBeUndefined();
      expect(ex.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
    });

    it("an ELF whose header type cannot be read gives no negative", async () => {
      const deps = createMockDeps();
      mockConn(deps, {
        fileType: "data",
        iIjOut: JSON.stringify({ arch: "x86", bits: 64, bintype: "elf", havecode: true }),
        ihjOut: "not json",
      });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("with no type from file, an ELF gives no negative, since it may be an unrelocated object", async () => {
      const deps = createMockDeps();
      mockConn(deps, { fileType: "", iIjOut: JSON.stringify({ arch: "x86", bits: 64, bintype: "elf", havecode: true }) });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("reads the type with file -b, so the sample's name cannot change it", async () => {
      const deps = createMockDeps();
      mockConn(deps, {});
      await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" });
      const fileCall = vi.mocked(deps.connector.execute).mock.calls.map(([c]) => c as string[]).find((c) => c[0] === "file")!;
      expect(fileCall[1]).toBe("-b");
    });
  });

  describe("incomplete string lists and section data never yield a negative", () => {
    const TRUNC = '[{"vaddr":1,"string":"x"}\n\n[OUTPUT TRUNCATED - exceeded 10MB limit]';

    it("a truncated whole-file string scan is not reported as the string being absent (native)", async () => {
      const deps = createMockDeps();
      mockConn(deps, { izjOut: "[]", izzjOut: TRUNC });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.match_count).toBe(0);
      expect(env.data.string_scan_complete).toBe(false);
    });

    it("a whole-file string scan that exited non-zero is not reported as absence", async () => {
      const deps = createMockDeps();
      mockConn(deps, { izjOut: "[]", izzjOut: "[]", izzjExit: 139 });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.string_scan_complete).toBe(false);
    });

    it("a section without a size, or section data that is not JSON, makes a missing xref unknown", async () => {
      for (const out of [
        pass2("[]").replace('"vsize":512,', ""),
        pass2("[]").replace(/\[\{"name":"\.text".*?\]\n/s, "not json\n"),
        pass2("[]").replace('"name":".text","vaddr":4096,', '"name":".text",'),
      ]) {
        expect(out).not.toBe(pass2("[]"));
        const deps = createMockDeps();
        mockConn(deps, { pass2Out: out });
        const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
        expect(env.data.matches[0].xref_status).toBe("unknown");
      }
    });

    it("a section without a permission string makes a missing xref unknown", async () => {
      const deps = createMockDeps();
      const out = pass2("[]").replace('"perm":"-r-x"', '"flags":"-r-x"');
      expect(out).not.toBe(pass2("[]"));
      mockConn(deps, { pass2Out: out });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });
  });

  describe("unreadable xref entries never yield a negative", () => {
    it("a malformed entry beside a data-section xref is unknown", async () => {
      const deps = createMockDeps();
      const dataRef = '{"from":8300,"type":"DATA"}'; // .rdata, not code
      mockConn(deps, { pass2Out: pass2(`[${dataRef},{"type":"STRN","opcode":"lea rax, str.secret"}]`) });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("unknown");
    });

    it("a readable code xref still counts beside a malformed entry", async () => {
      const deps = createMockDeps();
      mockConn(deps, { pass2Out: pass2(`[${CODE_XREF.slice(1, -1)},{"type":"STRN"}]`) });
      const env = parseEnvelope(await handleVerifyStringUsage(deps, { file: "x.exe", query: "secret-marker" }));
      expect(env.data.matches[0].xref_status).toBe("referenced_from_code");
    });
  });
});
