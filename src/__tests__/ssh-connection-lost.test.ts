import { describe, it, expect } from "vitest";
import { PassThrough } from "stream";
import { SSHConnector } from "../connectors/ssh.js";
import { handleRunTool } from "../handlers/run-tool.js";
import type { HandlerDeps } from "../handlers/types.js";

// ssh2 emits "close" with the exit code, with null and a signal name after a signal death, and
// with no arguments when the connection drops before the command's exit status arrives.
function connectorClosingWith(closeArgs: unknown[] = [], stdout = "first half\n"): SSHConnector {
  const connector = new SSHConnector({ host: "h", user: "u", port: 22, password: "p" });
  (connector as unknown as { client: unknown }).client = {
    end: () => {},
    exec: (_cmd: string, cb: (err: undefined, stream: unknown) => void) => {
      const stream = Object.assign(new PassThrough({ emitClose: false }), {
        stderr: new PassThrough(),
        end: () => {},
      });
      setImmediate(() => {
        cb(undefined, stream);
        stream.emit("data", Buffer.from(stdout));
        stream.stderr.emit("data", Buffer.from("warning\n"));
        stream.emit("close", ...closeArgs);
      });
    },
  };
  return connector;
}

describe("SSHConnector when the connection drops during a command", () => {
  it.each([
    ["execute", (c: SSHConnector) => c.execute(["tool"])],
    ["executeShell", (c: SSHConnector) => c.executeShell("tool")],
  ])("%s flags the result and keeps the partial output", async (_name, run) => {
    await expect(run(connectorClosingWith())).resolves.toEqual({
      stdout: "first half",
      stderr: "warning",
      exitCode: -1,
      connectionLost: true,
    });
  });

  it("does not flag a non-zero exit or a signal death", async () => {
    for (const [args, exitCode] of [[[3], 3], [[null, "SIGSEGV"], null]] as const) {
      const result = await connectorClosingWith([...args]).execute(["tool"]);
      expect(result).toEqual({ stdout: "first half", stderr: "warning", exitCode });
    }
  });

  const depsFor = (connector: SSHConnector) =>
    ({
      connector,
      config: { mode: "ssh", samplesDir: "/s", outputDir: "/o", timeout: 5, noSandbox: true },
    }) as unknown as HandlerDeps;

  it("run_tool says when it also cut the partial output to the response limit", async () => {
    const connector = connectorClosingWith([], "x".repeat(150 * 1024));
    const result = await handleRunTool(depsFor(connector), { command: "tool" });
    const { data } = JSON.parse(result.content[0].text);
    expect(data.partial_stdout).toHaveLength(100 * 1024);
    expect(data.partial_output_truncated).toBe(true);
  });

  it("run_tool reports an error and labels the output as partial", async () => {
    const result = await handleRunTool(depsFor(connectorClosingWith()), { command: "tool" });
    const body = JSON.parse(result.content[0].text);
    expect(result.isError).toBe(true);
    expect(body).toMatchObject({
      success: false,
      error_code: "CONNECTION_LOST",
      error_category: "connection",
      data: { command: "tool", partial_stdout: "first half", partial_stderr: "warning" },
    });
    expect(body.data).not.toHaveProperty("stdout");
    expect(body.data).not.toHaveProperty("partial_output_truncated");
  });
});
