import { describe, it, expect } from "vitest";
import { PassThrough } from "stream";
import { SSHConnector } from "../connectors/ssh.js";

// The stub command exits only after its stdin closes, like a tool that prompts for input.
function connectorWithPromptingCommand(): SSHConnector {
  const connector = new SSHConnector({ host: "h", user: "u", port: 22, password: "p" });
  (connector as unknown as { client: unknown }).client = {
    end: () => {},
    exec: (_cmd: string, cb: (err: undefined, stream: unknown) => void) => {
      const stream = Object.assign(new PassThrough({ emitClose: false }), {
        stderr: new PassThrough(),
      });
      stream.on("finish", () => setImmediate(() => stream.emit("close", 0)));
      setImmediate(() => cb(undefined, stream));
    },
  };
  return connector;
}

describe("SSHConnector closes the command's stdin", () => {
  it("execute returns when the command waits for input", async () => {
    const r = await connectorWithPromptingCommand().execute(["cat"], { timeout: 1000 });
    expect(r.exitCode).toBe(0);
  });

  it("executeShell returns when the command waits for input", async () => {
    const r = await connectorWithPromptingCommand().executeShell("cat", { timeout: 1000 });
    expect(r.exitCode).toBe(0);
  });
});
