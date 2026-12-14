import { spawn } from "child_process";
import { copyFileSync, writeFileSync, mkdirSync, existsSync } from "fs";
import { constants } from "os";
import { StringDecoder } from "string_decoder";
import type { Connector, ExecOptions, ExecResult } from "./index.js";
import { truncateOutput } from "./truncate-output.js";

// Output size limit (10MB)
const MAX_OUTPUT_SIZE = 10 * 1024 * 1024;

/**
 * The exit code to report for a finished child. Node reports a null code when a signal ended
 * the process, and treating that as 0 would report a killed tool as a success. A signal maps
 * to 128 + its number, the status a shell reports and `docker exec` returns (137 for SIGKILL).
 */
export function localExitCode(code: number | null, signal: NodeJS.Signals | null): number {
  if (code !== null) return code;
  if (signal) return 128 + (constants.signals[signal] ?? 0);
  return 1;
}

// Allowed environment variables for tool execution
// Only pass essential vars to prevent leaking sensitive data
const ALLOWED_ENV_VARS = [
  "PATH",
  "HOME",
  "USER",
  "SHELL",
  "TERM",
  "LANG",
  "LC_ALL",
  "TZ",
  // Tool-specific vars that may be needed
  "PYTHONPATH",
  "JAVA_HOME",
];

export class LocalConnector implements Connector {
  async execute(command: string[], options: ExecOptions = {}): Promise<ExecResult> {
    // Validate command array is not empty
    if (command.length === 0) {
      throw new Error("Command array cannot be empty");
    }

    const timeout = options.timeout || 300000;
    const [cmd, ...args] = command;

    // Filter environment variables to only allowed ones
    const filteredEnv: NodeJS.ProcessEnv = {};
    for (const key of ALLOWED_ENV_VARS) {
      if (process.env[key]) {
        filteredEnv[key] = process.env[key];
      }
    }

    // Ensure the working directory exists before spawning. child_process.spawn
    // chdir's before exec, and a missing cwd surfaces as "spawn <cmd> ENOENT" —
    // Node reports it as if the executable were missing, not the directory. The
    // samples/output dir can be absent (fresh VM) or wiped mid-session (snapshot
    // restore, cleanup), so create it on demand rather than failing every tool call.
    if (options.cwd && !existsSync(options.cwd)) {
      try {
        mkdirSync(options.cwd, { recursive: true });
      } catch {
        /* best-effort: if this fails, spawn surfaces the underlying error */
      }
    }

    return new Promise((resolve, reject) => {
      let timedOut = false;
      let stdout = "";
      let stderr = "";
      let outputTruncated = false;
      // One decoder per stream, so a multi-byte UTF-8 character split across two chunks decodes whole.
      const outDec = new StringDecoder("utf8");
      const errDec = new StringDecoder("utf8");

      const proc = spawn(cmd, args, {
        cwd: options.cwd,
        env: filteredEnv,
        stdio: ["ignore", "pipe", "pipe"],
      });

      const timer = setTimeout(() => {
        timedOut = true;
        proc.kill("SIGKILL");
        reject(new Error(`Command timed out after ${timeout / 1000} seconds`));
      }, timeout);

      proc.stdout.on("data", (data: Buffer) => {
        if (stdout.length < MAX_OUTPUT_SIZE) {
          stdout += outDec.write(data);
          if (stdout.length >= MAX_OUTPUT_SIZE) {
            stdout = truncateOutput(stdout, MAX_OUTPUT_SIZE);
            outputTruncated = true;
          }
        }
      });

      proc.stderr.on("data", (data: Buffer) => {
        if (stderr.length < MAX_OUTPUT_SIZE) {
          stderr += errDec.write(data);
          if (stderr.length >= MAX_OUTPUT_SIZE) {
            stderr = truncateOutput(stderr, MAX_OUTPUT_SIZE);
            outputTruncated = true;
          }
        }
      });

      proc.on("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });

      proc.on("close", (code, signal) => {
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
          exitCode: localExitCode(code, signal),
        });
      });
    });
  }

  async executeShell(command: string, options: ExecOptions = {}): Promise<ExecResult> {
    // Execute command through bash shell to support pipes and redirects
    return this.execute(["bash", "-c", command], options);
  }

  async writeFile(remotePath: string, content: Buffer): Promise<void> {
    writeFileSync(remotePath, content);
  }

  async writeFileFromPath(remotePath: string, hostPath: string): Promise<void> {
    copyFileSync(hostPath, remotePath);
  }

  async readFileToPath(remotePath: string, hostPath: string): Promise<void> {
    copyFileSync(remotePath, hostPath);
  }

  async disconnect(): Promise<void> {
    // No persistent connection for local mode
  }
}
