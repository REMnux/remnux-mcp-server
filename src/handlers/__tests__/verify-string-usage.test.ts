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
  },
) {
  vi.mocked(deps.connector.execute).mockImplementation(async (cmd) => {
    const c = cmd as string[];
    if (c[0] === "test") return ok("", 0);
    if (c[0] === "file") return ok(opts.fileType ?? PE);
    if (c[0] === "diec") return ok(opts.diecOut ?? "{}");
    if (c[0] === "r2") {
      if (opts.r2Missing) return fail("r2: not found", 127);
      const cIdx = c.indexOf("-c");
      const sub = c[cIdx + 1];
      if (sub === "izj" || sub === "izzj") return ok(opts.izjOut ?? izj());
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
        .filter((sub) => !["izj", "izzj", "iIj"].includes(sub));
      expect(r2Calls).toHaveLength(1);
      return r2Calls[0];
    }

    // radare2 6.2.4's iIj arch values, measured on REMnux: x86 for i386 and x86-64 PEs,
    // arm for arm64 ELF and PE files, cil for a .NET assembly.
    it("x86 keeps the plain aa; aar pass", async () => {
      for (const bits of [32, 64]) {
        expect(needsEmulation("x86")).toBe(false);
        const cmd = await analysisPassFor({ iIjOut: iIj("x86", bits) });
        expect(cmd).toContain("aa; aar;");
        expect(cmd).not.toContain("aae");
      }
    });

    it("non-x86 adds aae, which resolves two-instruction address loads", async () => {
      for (const arch of ["arm", "mips", "ppc", "riscv", "cil"]) {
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
});
