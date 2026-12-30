import { Client } from "ssh2";
import { StringDecoder } from "string_decoder";
import type { Connector, ExecOptions, ExecResult } from "./index.js";
import { truncateOutput } from "./truncate-output.js";

// Output size limit (10MB)
const MAX_OUTPUT_SIZE = 10 * 1024 * 1024;

export interface SSHConfig {
  host: string;
  user: string;
  port: number;
  privateKey?: string;
  password?: string;
}

export class SSHConnector implements Connector {
  private config: SSHConfig;
  private client: Client | null = null;

  constructor(config: SSHConfig) {
    this.config = config;
  }

  private async connect(): Promise<Client> {
    if (this.client) {
      // Health check: verify the cached connection is still usable
      // ssh2 Client exposes ._sock (underlying socket) — if it's destroyed, reconnect
      const sock = (this.client as unknown as Record<string, unknown>)._sock as
        | { destroyed?: boolean }
        | undefined;
      if (sock?.destroyed) {
        this.client = null;
      } else {
        return this.client;
      }
    }

    return new Promise((resolve, reject) => {
      const client = new Client();

      client.on("ready", () => {
        this.client = client;
        resolve(client);
      });

      client.on("error", (err) => {
        this.client = null;
        reject(err);
      });

      client.on("close", () => {
        this.client = null;
      });

      // Try to connect with private key first, then password
      const connectConfig: Parameters<Client["connect"]>[0] = {
        host: this.config.host,
        port: this.config.port,
        username: this.config.user,
      };

      if (this.config.privateKey) {
        connectConfig.privateKey = this.config.privateKey;
      } else if (this.config.password) {
        connectConfig.password = this.config.password;
      } else {
        // Use SSH agent
        connectConfig.agent = process.env.SSH_AUTH_SOCK;
      }

      client.connect(connectConfig);
    });
  }

  // Prefix a command so a missing remote working directory is created (mkdir -p)
  // before cd, rather than failing the tool call when the samples/output dir is
  // absent. Mirrors the local connector. Returns the command unchanged when no cwd
  // is set. The cwd path is single-quote escaped, same as the command arguments.
  buildCwdCommand(command: string, cwd?: string): string {
    if (!cwd) return command;
    const q = `'${cwd.replace(/'/g, "'\\''")}'`;
    return `mkdir -p ${q} && cd ${q} && ${command}`;
  }

  async execute(command: string[], options: ExecOptions = {}): Promise<ExecResult> {
    const client = await this.connect();
    const timeout = options.timeout || 300000;

    // Validate command array is not empty
    if (command.length === 0) {
      throw new Error("Command array cannot be empty");
    }

    // Proper shell escaping using single quotes
    // Single quotes preserve everything literally except single quotes themselves
    // To include a single quote: end single quote, add escaped single quote, start single quote again
    const cmdString = command
      .map((arg) => `'${arg.replace(/'/g, "'\\''")}'`)
      .join(" ");

    // Create the remote working directory if missing, then cd into it.
    const fullCmd = this.buildCwdCommand(cmdString, options.cwd);

    return new Promise((resolve, reject) => {
      let timedOut = false;

      const timer = setTimeout(() => {
        timedOut = true;
        // Clean up the SSH connection on timeout
        this.client?.end();
        this.client = null;
        reject(new Error(`Command timed out after ${timeout / 1000} seconds`));
      }, timeout);

      client.exec(fullCmd, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          return reject(err);
        }

        // Close the command's stdin, as the Docker and local connectors do. Otherwise a tool
        // that prompts for input waits until its timeout.
        stream.end();

        let stdout = "";
        let stderr = "";
        let outputTruncated = false;
        // One decoder per stream, so a multi-byte UTF-8 character split across two chunks decodes whole.
        const outDec = new StringDecoder("utf8");
        const errDec = new StringDecoder("utf8");

        stream.on("data", (data: Buffer) => {
          if (stdout.length < MAX_OUTPUT_SIZE) {
            stdout += outDec.write(data);
            if (stdout.length >= MAX_OUTPUT_SIZE) {
              stdout = truncateOutput(stdout, MAX_OUTPUT_SIZE);
              outputTruncated = true;
            }
          }
        });

        stream.stderr.on("data", (data: Buffer) => {
          if (stderr.length < MAX_OUTPUT_SIZE) {
            stderr += errDec.write(data);
            if (stderr.length >= MAX_OUTPUT_SIZE) {
              stderr = truncateOutput(stderr, MAX_OUTPUT_SIZE);
              outputTruncated = true;
            }
          }
        });

        // ssh2 passes no code only when the connection or channel closed before sshd sent the
        // command's exit status or signal.
        stream.on("close", (code?: number) => {
          if (timedOut) return;
          clearTimeout(timer);
          if (stdout.length < MAX_OUTPUT_SIZE) stdout += outDec.end();
          if (stderr.length < MAX_OUTPUT_SIZE) stderr += errDec.end();

          let finalStdout = stdout.trim();
          if (outputTruncated) {
            finalStdout += "\n\n[OUTPUT TRUNCATED - exceeded 10MB limit]";
          }

          resolve({
            stdout: finalStdout,
            stderr: stderr.trim(),
            ...(code === undefined ? { exitCode: -1, connectionLost: true } : { exitCode: code }),
          });
        });
      });
    });
  }

  async executeShell(command: string, options: ExecOptions = {}): Promise<ExecResult> {
    const client = await this.connect();
    const timeout = options.timeout || 300000;

    // Calculate shell timeout (slightly shorter than client timeout to fire first)
    const clientTimeoutSecs = Math.floor(timeout / 1000);
    const shellTimeoutSecs = Math.max(clientTimeoutSecs - 5, 10); // 5s buffer, min 10s

    // Escape command for bash -c (single quotes with proper escaping)
    const escapedCmd = command.replace(/'/g, "'\\''");

    // Wrap with GNU timeout: SIGTERM first, SIGKILL after 10s grace period
    const wrappedCmd = `timeout -s TERM -k 10s ${shellTimeoutSecs}s bash -c '${escapedCmd}'`;

    // Create the remote working directory if missing, then cd into it.
    const fullCmd = this.buildCwdCommand(wrappedCmd, options.cwd);

    return new Promise((resolve, reject) => {
      let timedOut = false;

      const timer = setTimeout(() => {
        timedOut = true;
        this.client?.end();
        this.client = null;
        reject(new Error(`Command timed out after ${timeout / 1000} seconds`));
      }, timeout);

      client.exec(fullCmd, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          return reject(err);
        }

        // Close the command's stdin, for the same reason as in execute().
        stream.end();

        let stdout = "";
        let stderr = "";
        let outputTruncated = false;
        // One decoder per stream, so a multi-byte UTF-8 character split across two chunks decodes whole.
        const outDec = new StringDecoder("utf8");
        const errDec = new StringDecoder("utf8");

        stream.on("data", (data: Buffer) => {
          if (stdout.length < MAX_OUTPUT_SIZE) {
            stdout += outDec.write(data);
            if (stdout.length >= MAX_OUTPUT_SIZE) {
              stdout = truncateOutput(stdout, MAX_OUTPUT_SIZE);
              outputTruncated = true;
            }
          }
        });

        stream.stderr.on("data", (data: Buffer) => {
          if (stderr.length < MAX_OUTPUT_SIZE) {
            stderr += errDec.write(data);
            if (stderr.length >= MAX_OUTPUT_SIZE) {
              stderr = truncateOutput(stderr, MAX_OUTPUT_SIZE);
              outputTruncated = true;
            }
          }
        });

        // ssh2 passes no code only when the connection or channel closed before sshd sent the
        // command's exit status or signal.
        stream.on("close", (code?: number) => {
          if (timedOut) return;
          clearTimeout(timer);
          if (stdout.length < MAX_OUTPUT_SIZE) stdout += outDec.end();
          if (stderr.length < MAX_OUTPUT_SIZE) stderr += errDec.end();

          let finalStdout = stdout.trim();
          if (outputTruncated) {
            finalStdout += "\n\n[OUTPUT TRUNCATED - exceeded 10MB limit]";
          }

          resolve({
            stdout: finalStdout,
            stderr: stderr.trim(),
            ...(code === undefined ? { exitCode: -1, connectionLost: true } : { exitCode: code }),
          });
        });
      });
    });
  }

  // ssh2 2.x throws from createReadStream and createWriteStream if the connection
  // dropped while the SFTP session was starting. The connector calls them inside an
  // ssh2 callback, where an uncaught throw ends the server process, so return the
  // error for the caller to reject with.
  private openSftpStream<T>(open: () => T): T | Error {
    try {
      return open();
    } catch (err) {
      return err instanceof Error ? err : new Error(String(err));
    }
  }

  async writeFile(remotePath: string, content: Buffer): Promise<void> {
    const client = await this.connect();

    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          return reject(new Error(`SFTP error: ${err.message}`));
        }

        const writeStream = this.openSftpStream(() => sftp.createWriteStream(remotePath));
        if (writeStream instanceof Error) {
          sftp.end();
          return reject(new Error(`SFTP write error: ${writeStream.message}`));
        }

        writeStream.on("error", (writeErr: Error) => {
          sftp.end();
          reject(new Error(`SFTP write error: ${writeErr.message}`));
        });

        writeStream.on("close", () => {
          sftp.end();
          resolve();
        });

        writeStream.end(content);
      });
    });
  }

  async writeFileFromPath(remotePath: string, hostPath: string): Promise<void> {
    const client = await this.connect();
    const { createReadStream } = await import("fs");
    const { pipeline } = await import("stream/promises");

    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          return reject(new Error(`SFTP error: ${err.message}`));
        }

        const writeStream = this.openSftpStream(() => sftp.createWriteStream(remotePath));
        if (writeStream instanceof Error) {
          sftp.end();
          return reject(new Error(`SFTP write error: ${writeStream.message}`));
        }
        const readStream = createReadStream(hostPath);

        pipeline(readStream, writeStream)
          .then(() => {
            sftp.end();
            resolve();
          })
          .catch((pipeErr) => {
            sftp.end();
            reject(new Error(`SFTP write error: ${pipeErr.message}`));
          });
      });
    });
  }

  async readFileToPath(remotePath: string, hostPath: string): Promise<void> {
    const client = await this.connect();
    const { createWriteStream } = await import("fs");
    const { pipeline } = await import("stream/promises");

    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          return reject(new Error(`SFTP error: ${err.message}`));
        }

        const readStream = this.openSftpStream(() => sftp.createReadStream(remotePath));
        if (readStream instanceof Error) {
          sftp.end();
          return reject(new Error(`SFTP read error: ${readStream.message}`));
        }
        const writeStream = createWriteStream(hostPath);

        pipeline(readStream, writeStream)
          .then(() => {
            sftp.end();
            resolve();
          })
          .catch((pipeErr) => {
            sftp.end();
            reject(new Error(`SFTP read error: ${pipeErr.message}`));
          });
      });
    });
  }

  async disconnect(): Promise<void> {
    if (this.client) {
      this.client.end();
      this.client = null;
    }
  }
}
