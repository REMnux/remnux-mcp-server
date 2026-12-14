/**
 * Live check that DockerConnector decodes UTF-8 across exec frames. Docker sends each write as
 * its own frame, so a character whose bytes arrive in two writes spans two frames.
 *
 * Run with: LIVE_TEST=1 pnpm exec vitest run src/__tests__/docker-utf8-live.test.ts
 * Prerequisite: a running REMnux container (name via CONTAINER, default "remnux").
 */
import { describe, it, expect } from "vitest";
import { DockerConnector } from "../connectors/docker.js";

describe.skipIf(!process.env.LIVE_TEST)("DockerConnector UTF-8 across frames (live)", () => {
  it("decodes a character whose bytes arrive in separate writes", async () => {
    const c = new DockerConnector(process.env.CONTAINER ?? "remnux");
    const r = await c.execute(["sh", "-c", "printf 'caf\\303'; sleep 0.3; printf '\\251'; printf 'x\\303' >&2; sleep 0.3; printf '\\251' >&2"], {
      timeout: 30000,
    });
    expect(r.stdout).toBe("café");
    expect(r.stderr).toBe("xé");
  });
});
