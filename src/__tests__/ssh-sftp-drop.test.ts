import { describe, it, expect, vi } from "vitest";
import { SSHConnector } from "../connectors/ssh.js";

// ssh2 2.x throws "Not connected" from createReadStream and createWriteStream when the
// connection drops during SFTP startup. ssh2 runs the sftp() callback from a socket event,
// so the stub defers it. The connector's Promise would catch a throw in a synchronous
// callback, and these tests would then pass without the fix.
function droppedSftp() {
  const connector = new SSHConnector({ host: "h", user: "u", port: 22, password: "p" });
  const notConnected = () => {
    throw new Error("Not connected");
  };
  const end = vi.fn();
  const sftp = { createReadStream: notConnected, createWriteStream: notConnected, end };
  (connector as unknown as { client: unknown }).client = {
    sftp: (cb: (err: undefined, session: unknown) => void) => setImmediate(() => cb(undefined, sftp)),
  };
  return { connector, end };
}

describe("SSHConnector when the connection drops during SFTP startup", () => {
  it.each([
    ["writeFile", "write", (c: SSHConnector) => c.writeFile("/tmp/x", Buffer.from("x"))],
    ["writeFileFromPath", "write", (c: SSHConnector) => c.writeFileFromPath("/tmp/x", "/nonexistent/x")],
    ["readFileToPath", "read", (c: SSHConnector) => c.readFileToPath("/tmp/x", "/nonexistent/x")],
  ])("%s rejects and closes the SFTP session", async (_name, kind, transfer) => {
    const { connector, end } = droppedSftp();
    await expect(transfer(connector)).rejects.toThrow(`SFTP ${kind} error: Not connected`);
    expect(end).toHaveBeenCalledOnce();
  });
});
