import { describe, it, expect } from "vitest";
import { LocalConnector, localExitCode } from "../local.js";

describe("localExitCode", () => {
  it("passes a normal exit code through", () => {
    expect(localExitCode(0, null)).toBe(0);
    expect(localExitCode(3, null)).toBe(3);
  });

  it("reports a signal as 128 + its number, never 0", () => {
    expect(localExitCode(null, "SIGKILL")).toBe(137);
    expect(localExitCode(null, "SIGSEGV")).toBe(139);
    expect(localExitCode(null, "SIGTERM")).toBe(143);
  });

  it("reports a failure when Node gives neither", () => {
    expect(localExitCode(null, null)).toBe(1);
  });
});

describe.skipIf(process.platform === "win32")("LocalConnector and a signal", () => {
  it("a process that kills itself with SIGSEGV reports 139, as a crashing tool would", async () => {
    const r = await new LocalConnector().execute(["sh", "-c", "echo partial; kill -SEGV $$"], { timeout: 10000 });
    expect(r.stdout).toBe("partial");
    expect(r.exitCode).toBe(139);
  });
});

describe.skipIf(process.platform === "win32")("LocalConnector and UTF-8 split across chunks", () => {
  it("decodes a character whose bytes arrive in separate writes", async () => {
    // printf writes the first byte of "é" (c3), pauses, then the second (a9).
    const r = await new LocalConnector().execute(["sh", "-c", "printf 'caf\\303'; sleep 0.3; printf '\\251'"], { timeout: 10000 });
    expect(r.stdout).toBe("café");
  });
});
