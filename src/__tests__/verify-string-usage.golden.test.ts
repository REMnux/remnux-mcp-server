/**
 * Golden end-to-end test for verify_string_usage against a REAL radare2.
 *
 * Catches radare2-version field drift that the synthetic-JSON unit tests cannot.
 * Uses only the committed synthetic fixture (src/__tests__/fixtures/probe.c) — no
 * private sample, no committed binary. Skipped by default.
 *
 * Run with:
 *   R2_GOLDEN_TEST=1 pnpm exec vitest run src/__tests__/verify-string-usage.golden.test.ts
 *
 * Prerequisites: a running REMnux container (gcc + radare2). Name via CONTAINER
 * (default "remnux").
 */

import { describe, it, expect, beforeAll } from "vitest";
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createConnector } from "../connectors/index.js";
import { handleVerifyStringUsage } from "../handlers/verify-string-usage.js";
import { SessionState } from "../state/session.js";
import type { HandlerDeps } from "../handlers/types.js";

interface VerifyEnv {
  success: boolean;
  data: {
    is_code_file?: boolean;
    analysis_complete?: boolean;
    r2_version?: string;
    matches: Array<{ xref_status: string; note: string }>;
  };
}

const CONTAINER = process.env.CONTAINER ?? "remnux";
const SAMPLES_DIR = "/home/remnux/files/samples";
const runGolden = !!process.env.R2_GOLDEN_TEST;

const LIVE = "PROBE_LIVE_STRING_REFERENCED_BY_CODE_0001";
const OBJ_LIVE = "PROBE_OBJ_LIVE_STRING_0001";
const OBJ_DEAD = "PROBE_OBJ_DEAD_STRING_0001";
const NET_LIVE = "PROBE_NET_LIVE_STRING_LOADED_BY_LDSTR_0001";
const NET_DEAD = "PROBE_NET_DEAD_STRING_NO_LDSTR_0001";
// radare2 6.2.4 applies these objects' relocations correctly, addend included, except for
// i386 COFF (it drops the DIR32 addend) and arm64 COFF (no reference resolves).
const OBJECT_KINDS = [
  { kind: "coff-amd64", resolved: true },
  { kind: "elf-x86_64", resolved: true },
  { kind: "coff-i386", resolved: false },
  { kind: "coff-arm64", resolved: false },
];
const DEAD = "PROBE_DEAD_STRING_NO_CODE_XREF_0001";

describe.skipIf(!runGolden)("verify_string_usage golden (real radare2)", () => {
  let deps: HandlerDeps;

  beforeAll(async () => {
    const status = execSync(`docker inspect --format='{{.State.Running}}' ${CONTAINER}`, { encoding: "utf-8" }).trim();
    if (status !== "true") throw new Error(`Container ${CONTAINER} is not running`);

    // Compile the committed synthetic source to an ELF inside the container.
    const probeC = readFileSync(fileURLToPath(new URL("./fixtures/probe.c", import.meta.url)), "utf-8");
    execSync(`docker exec -i ${CONTAINER} bash -c 'cat > /tmp/probe.c && gcc -O0 -no-pie -o ${SAMPLES_DIR}/probe /tmp/probe.c'`, {
      input: probeC,
    });
    // An object file in the container's native ELF flavour, plus synthetic COFF and ELF objects
    // whose string loads are relocations, and a .NET assembly compiled with mcs.
    execSync(`docker exec ${CONTAINER} gcc -O0 -c -o ${SAMPLES_DIR}/probe.o /tmp/probe.c`);
    const objects = readFileSync(fileURLToPath(new URL("./fixtures/probe-objects.py", import.meta.url)), "utf-8");
    execSync(`docker exec -i ${CONTAINER} bash -c 'cat > /tmp/probe-objects.py'`, { input: objects });
    for (const kind of OBJECT_KINDS.map((k) => k.kind)) {
      execSync(`docker exec ${CONTAINER} python3 /tmp/probe-objects.py ${SAMPLES_DIR}/probe-${kind}.obj ${kind}`);
    }
    const probeCs = readFileSync(fileURLToPath(new URL("./fixtures/probe.cs", import.meta.url)), "utf-8");
    execSync(`docker exec -i ${CONTAINER} bash -c 'cat > /tmp/probe.cs && mcs -out:${SAMPLES_DIR}/probe_net.exe /tmp/probe.cs'`, {
      input: probeCs,
    });

    const connector = await createConnector({ mode: "docker", container: CONTAINER });
    deps = {
      connector,
      config: { samplesDir: SAMPLES_DIR, outputDir: "/home/remnux/files/output", timeout: 300, noSandbox: false, mode: "docker" },
      sessionState: new SessionState(),
    };
  });

  async function verify(query: string, file = "probe"): Promise<VerifyEnv> {
    const res = await handleVerifyStringUsage(deps, { file, query });
    return JSON.parse((res.content as Array<{ text: string }>)[0].text) as VerifyEnv;
  }

  it("a code-referenced string → referenced_from_code", async () => {
    const env = await verify(LIVE);
    expect(env.success).toBe(true);
    expect(env.data.is_code_file).toBe(true);
    expect(env.data.analysis_complete).toBe(true);
    expect(env.data.r2_version).toBeTruthy();
    expect(env.data.matches[0].xref_status).toBe("referenced_from_code");
  });

  it("a present-but-unreferenced string → no_code_xrefs_detected (a real complete-analysis negative)", async () => {
    const env = await verify(DEAD);
    expect(env.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
    expect(env.data.matches[0].note).toContain("This is NOT evidence the string is unused");
  });

  it("a native object file: the relocated string load is found, the unused string is a negative", async () => {
    const live = await verify(LIVE, "probe.o");
    expect(live.data.matches[0].xref_status).toBe("referenced_from_code");
    const dead = await verify(DEAD, "probe.o");
    expect(dead.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
  });

  for (const { kind, resolved } of OBJECT_KINDS) {
    it(`${kind} object: ${resolved ? "relocations resolve the live string" : "unresolved relocations make it unknown"}`, async () => {
      const live = await verify(OBJ_LIVE, `probe-${kind}.obj`);
      const dead = await verify(OBJ_DEAD, `probe-${kind}.obj`);
      expect(live.data.is_code_file).toBe(true);
      if (resolved) {
        expect(live.data.matches[0].xref_status).toBe("referenced_from_code");
        expect(dead.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
      } else {
        expect(live.data.matches[0].xref_status).toBe("unknown");
        expect(dead.data.matches[0].xref_status).toBe("unknown");
      }
    });
  }

  it(".NET: the ldstr'd string names its method, the unloaded constant is a negative", async () => {
    const live = await verify(NET_LIVE, "probe_net.exe");
    expect(live.data.matches[0].xref_status).toBe("referenced_from_code");
    expect(JSON.stringify(live.data.matches[0])).toContain("Probe::Main");
    const dead = await verify(NET_DEAD, "probe_net.exe");
    expect(dead.data.matches[0].xref_status).toBe("no_code_xrefs_detected");
  });

  it(".NET: a nested class's method is named Outer/Inner, and an escaped literal still matches", async () => {
    const nested = await verify("PROBE_NET_NESTED_STRING_0001", "probe_net.exe");
    expect(nested.data.matches[0].xref_status).toBe("referenced_from_code");
    expect(JSON.stringify(nested.data.matches[0])).toContain("Probe/Inner::Run");
    const special = await verify("PROBE_NET_SPECIAL_", "probe_net.exe");
    expect(special.data.matches[0].xref_status).toBe("referenced_from_code");
  });
});
