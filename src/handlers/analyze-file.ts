import { createHash } from "node:crypto";
import type { HandlerDeps } from "./types.js";
import { saveOversizedOutput } from "./output-spill.js";
import type { AnalyzeFileArgs } from "../schemas/tools.js";
import { validateFilePath } from "../security/blocklist.js";
import { matchFileType, CATEGORY_TAG_MAP } from "../file-type-mappings.js";
import type { DepthTier } from "../file-type-mappings.js";
import { toolRegistry, exitCodeIsFailure } from "../tools/registry.js";
import { buildCommandFromDefinition, resolveOutputPath, buildInvocationTemplate } from "../tools/invoker.js";
import { parseToolOutput } from "../parsers/index.js";
import { CAPA_STATIC_LIMITATION_NAMESPACE } from "../parsers/capa.js";
import type { Finding } from "../parsers/types.js";
import { formatResponse, formatError } from "../response.js";
import { REMnuxError } from "../errors/remnux-error.js";
import { toREMnuxError } from "../errors/error-mapper.js";
import { CONNECTION_LOST_MESSAGE } from "../connectors/index.js";
import { extractIOCs } from "../ioc/extractor.js";
import { sanitizeToolOutputForIOCScan } from "../utils/metadata-filter.js";
import { filterStderrNoise } from "../utils/stderr-filter.js";
import { resolveSamplePath } from "../utils/resolve-sample-path.js";
import { checkFileExists } from "../utils/check-file-exists.js";
import { absenceNoteOnTarget, missingCommandNotes } from "../utils/target-arch.js";
import { isCommandAbsent } from "../utils/missing-command.js";
import { getPreprocessors } from "../tools/preprocessors.js";
import { shouldSummarize, generateSummary, summarizeCapabilityEvidence } from "../analysis/index.js";
import {
  evaluateAdvisories,
  type AdvisoryContext,
} from "../tools/advisories.js";

interface ToolRun {
  name: string;
  command: string;
  output: string;
  exit_code: number;
  truncated?: boolean;
  full_output_length?: number;
  findings?: Finding[];
  metadata?: Record<string, unknown>;
  /** Output file the server saved for this tool. */
  saved_output_file?: string;
  /** The tool's parser could not read its output. */
  parse_failed?: boolean;
  /** The tool exited 0 but reported a failure of its own. */
  tool_reported_error?: boolean;
  /** The tool exited non-zero to report a result, judged from its complete output. */
  exit_is_result?: boolean;
}
interface ToolFailed { name: string; command: string; error: string }
interface ToolSkipped {
  name: string;
  command: string;
  invocation?: string;
  reason: string;
  /** Categorizes why the tool was skipped for clearer UX */
  skip_type: "not_installed" | "not_applicable" | "requires_user_args";
}

const YARA_TOOLS = new Set(["yara-forge", "yara-rules"]);

/** Join a skip reason and its architecture note, when there is one. */
function withNote(reason: string, note: string | undefined): string {
  return note ? `${reason}. ${note}` : reason;
}

/**
 * Return the architecture note for a tool that analyze_file does not run
 * itself, once `command -v` reports the tool missing. A hand-installed copy
 * gets no note steering the agent away from it.
 */
async function absentToolNote(connector: HandlerDeps["connector"], command: string): Promise<string | undefined> {
  const note = await absenceNoteOnTarget(connector, command);
  return note && (await isCommandAbsent(connector, command)) ? note : undefined;
}

/** diec detections (its "type: name" findings) that earn a container or packer label. */
const CONTAINER_LABELS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^sfx:.*Microsoft Cabinet/i, "Microsoft Cabinet SFX"],
  [/Nullsoft|NSIS/i, "NSIS installer"],
  [/Inno Setup/i, "Inno Setup"],
  [/PyInstaller/i, "PyInstaller"],
  [/AutoIt/i, "AutoIt compiled"],
  [/Themida|VMProtect|Enigma/i, "protected"],
  [/\bUPX\b/i, "UPX packed"],
];

/**
 * Name for a tool-output file the server writes into the output directory.
 * Sanitizing the sample name is lossy (every non-Latin letter becomes "_"), so a
 * short hash of the original name keeps two samples from overwriting each other's
 * output. The whole name stays within one 255-byte path component.
 */
export function spillFilename(toolName: string, sampleName: string): string {
  const suffix = createHash("sha256").update(sampleName).digest("hex").slice(0, 8);
  const room = 255 - toolName.length - suffix.length - "--.txt".length;
  const safe = sampleName.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, Math.max(1, room));
  return `${toolName}-${safe}-${suffix}.txt`;
}

/** Generate suggested next steps based on file category and analysis results */
export function generateNextSteps(
  category: string,
  depth: DepthTier,
  toolsRun: ToolRun[],
  toolsSkipped: ToolSkipped[],
  iocCount: number
): string[] {
  const steps: string[] = [];
  // A generic step that repeats a command this run already executed adds nothing.
  const ran = (name: string) => toolsRun.some(t => t.name === name);

  // Depth-based suggestions
  if (depth === "quick") {
    steps.push("Run with depth='standard' for more thorough analysis (capa, YARA rules, etc.)");
  } else if (depth === "standard") {
    steps.push("Run with depth='deep' for exhaustive analysis including floss string deobfuscation, decompilation, and XOR brute-force");
  }

  // Category-specific suggestions
  switch (category) {
    case "PE":
    case "DOTNET":
      if (!ran("upx-decompress") && !toolsRun.some(t => t.name === "capa" && t.findings && t.findings.length > 0)) {
        steps.push("File may be packed — try unpacking with 'upx -d' or specialized unpackers before re-analysis");
      }
      if (!ran("speakeasy")) steps.push("For dynamic analysis: use run_tool with 'speakeasy -t <file>' to emulate execution");
      if (!ran("pestr")) steps.push("Extract strings: run_tool command='pestr <file>' (extracts both ASCII and Unicode with section info)");
      steps.push("If this is a self-extracting archive (SFX/dropper): run_tool command='7z l <file>' to list embedded contents, then 'run_tool command=7z x <file> -o%OUTPUT%/sfx -y' to unpack them");
      break;
    case "PDF":
      steps.push("Extract suspicious objects: run_tool command='pdf-parser.py -o <obj_num> -d <file>'");
      steps.push("Decode JavaScript streams: run_tool command='pdf-parser.py -o <obj_num> -f -d <file>'");
      break;
    case "OLE2":
    case "OOXML":
      steps.push("Extract specific macro streams: run_tool command='oledump.py -s <stream_num> -v <file>'");
      if (!ran("pcodedmp")) steps.push("Decode VBA p-code for stomped macros: run_tool command='pcodedmp <file>'");
      break;
    case "Shellcode":
      if (!ran("speakeasy-sc-x86")) steps.push("Emulate 32-bit shellcode: run_tool command='speakeasy -t <file> -r -a x86'");
      if (!ran("speakeasy-sc-x64")) steps.push("Emulate 64-bit shellcode: run_tool command='speakeasy -t <file> -r -a amd64'");
      break;
    case "DataWithPEExtension":
      // The step covers both architectures, so it is stale only when both ran.
      if (!(ran("speakeasy-sc-x86") && ran("speakeasy-sc-x64"))) steps.push("Emulate as shellcode: run_tool command='speakeasy -t <file> -r -a x86' (try amd64 if no output)");
      if (!ran("1768")) steps.push("Check for Cobalt Strike beacon: run_tool command='1768.py <file>'");
      steps.push("Extract encoded content: run_tool command='base64dump.py -n 20 <file>'");
      break;
    case "PCAP":
      steps.push("Extract HTTP objects: run_tool command='tshark -r <file> --export-objects http,%OUTPUT%/http-objects'");
      steps.push("Reconstruct all TCP streams to files: run_tool command='tcpflow -r <file> -o %OUTPUT%/tcpflow'");
      steps.push("Carve transferred files by signature (catches non-HTTP transfers): run_tool command='tcpxtract -f <file> -o %OUTPUT%/carved'");
      steps.push("Search payloads for a host or string IOC: run_tool command='ngrep -I <file> -q -W byline \"<pattern>\"'");
      steps.push("Follow a specific TCP stream: run_tool command='tshark -r <file> -z follow,tcp,ascii,0'");
      break;
    case "Memory":
      steps.push("Dump suspicious process: run_tool command='vol3 -f <file> windows.memmap --pid <pid> --dump'");
      steps.push("Extract injected code: run_tool command='vol3 -f <file> windows.malfind --dump'");
      break;
    case "ETL":
      steps.push("Recover AMSI-scanned script content from the decoded trace: run_tool command='grep -B2 -A8 AmsiScript %OUTPUT%/etl2xml.xml' (manifest/logman captures log Microsoft_Antimalware_Scan_Interface events instead) — no matches means the trace holds no AMSI events, not that it is clean");
      steps.push("If %OUTPUT%/etl2pcap.pcap is larger than the 24-byte empty header, triage the extracted packets: run_tool command='capinfos %OUTPUT%/etl2pcap.pcap', then tshark, or copy the pcap into the samples directory to run analyze_file on it");
      break;
    case "Archive":
      steps.push("Unpack with the extract_archive tool (not raw unzip) — it auto-tries malware passwords (infected, malware, virus) and handles WinZip AES-256 .zip and header-encrypted .7z (-mhe=on) via 7z");
      steps.push("After extraction, run analyze_file or suggest_tools on each extracted file to continue analysis");
      break;
  }

  // NOTE: Cross-tool conditions like "autoit-ripper failed + diec detected AutoIt"
  // are now handled by the advisory framework (see advisories.ts).
  // This keeps generateNextSteps focused on category/depth suggestions.

  // Pointers to this run's own results come after the cap on generic suggestions,
  // so a full generic list cannot evict them.
  const runSpecific: string[] = [];
  if (iocCount > 0) {
    runSpecific.push("Extracted IOCs are in the 'iocs' field — consider threat intel lookup for network indicators");
  }
  const notInstalled = toolsSkipped.filter(t => t.skip_type === "not_installed");
  if (notInstalled.length > 0) {
    runSpecific.push(`${notInstalled.length} tool(s) not installed — run check_tools to see installation status`);
  }
  // Report-drafting pointer, only when the analysis produced something worth reporting.
  const hasSubstantiveResults =
    iocCount > 0 || toolsRun.some(t => t.findings && t.findings.length > 0);
  if (hasSubstantiveResults) {
    runSpecific.push(
      "Draft a report: get_report_template and get_report_guidance provide a bundled report template and writing " +
      "guidelines (offline); treat (Optional) section markers as conditional, not literal headings."
    );
  }

  return [...steps.slice(0, 5), ...runSpecific];
}

/** Generate a brief triage summary from analysis results */
export function generateTriageSummary(
  category: string,
  toolsRun: ToolRun[],
  iocCount: number
): string {
  const findings: string[] = [];

  // Count findings by severity
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  for (const tool of toolsRun) {
    if (tool.findings) {
      for (const f of tool.findings) {
        if (f.severity === "critical") criticalCount++;
        else if (f.severity === "high") highCount++;
        else if (f.severity === "medium") mediumCount++;
      }
    }
  }

  // Check for specific indicators
  const hasCapabilities = toolsRun.some(t =>
    t.name === "capa" && t.findings && t.findings.length > 0
  );
  const hasMacros = toolsRun.some(t =>
    t.name === "olevba" && t.output && !t.output.includes("No VBA macros found")
  );
  const hasPackerDetection = toolsRun.some(t =>
    t.name === "diec" && t.output && /packer|protector|crypter/i.test(t.output)
  );
  const hasAnomaly = toolsRun.some(t =>
    (t.name === "portex" || t.name === "pescan") && t.findings && t.findings.length > 0
  );
  // Read the rules each YARA parser resolved. Testing the output text instead read
  // the server's own "(no output)" placeholder as a match on every unmatched scan.
  const yaraMatched = (name: string) =>
    toolsRun.some(t => t.name === name && (t.findings?.length ?? 0) > 0);
  const hasYaraMatches = yaraMatched("yara-rules");
  const hasFamilyDetection = yaraMatched("yara-forge");
  // Only a configuration that passed 1768's own sanity check earns the token.
  const hasCobaltStrikeConfig = toolsRun.some(t =>
    t.name === "1768" && (t.findings ?? []).some(f => f.category === "cobalt-strike-config" && f.severity === "high")
  );

  // Detect shellcode loader/stub pattern: no imports + W+X section + low entropy
  const hasNoImports = toolsRun.some(t =>
    t.name === "yara-rules" && t.output?.includes("ImportTableIsBad")
  );
  const hasWriteExecute = toolsRun.some(t =>
    (t.name === "portex" || t.name === "pescan") &&
    t.output && /write.*execute|self-modifying/i.test(t.output)
  );
  const hasLowEntropy = toolsRun.some(t =>
    t.name === "portex" && t.output && /entropy[:\s]+0\.\d+/i.test(t.output)
  );
  const isShellcodeLoaderPattern = hasNoImports && hasWriteExecute && hasLowEntropy;

  // Build summary
  findings.push(`File type: ${category}`);

  // Container and packer labels come from diec, the tool whose job is identifying
  // them. Matching every tool's text instead picked up unpackers' own failure
  // messages ("not packed by UPX") and echoes of the sample's name.
  const diecDetections = toolsRun
    .filter(t => t.name === "diec")
    .flatMap(t => (t.findings ?? []).map(f => f.description));
  for (const [pattern, label] of CONTAINER_LABELS) {
    if (diecDetections.some(d => pattern.test(d))) findings.push(label);
  }

  if (isShellcodeLoaderPattern) findings.push("⚠️ Shellcode loader pattern (no imports + W+X section + low entropy)");
  if (hasPackerDetection) findings.push("Packer/protector detected");
  if (hasAnomaly) findings.push("PE anomalies detected");
  if (hasCapabilities) findings.push("Notable capabilities identified");
  if (hasMacros) findings.push("VBA macros present");
  if (hasCobaltStrikeConfig) findings.push("Cobalt Strike configuration recovered (1768)");
  if (hasFamilyDetection) findings.push("YARA family signature matched");
  if (hasYaraMatches) findings.push("YARA rules matched");

  if (criticalCount > 0) findings.push(`${criticalCount} critical-severity finding(s)`);
  else if (highCount > 0) findings.push(`${highCount} high-severity finding(s)`);
  else if (mediumCount > 0) findings.push(`${mediumCount} medium-severity finding(s)`);

  if (iocCount > 0) findings.push(`${iocCount} IOC(s) extracted`);

  // Every tool that returned, including those that failed, so "ran" rather than "completed".
  findings.push(`${toolsRun.length} tool(s) ran`);

  return findings.join(" | ");
}

const DEFAULT_OUTPUT_BUDGET = 40 * 1024; // 40KB default
const TOTAL_RESPONSE_BUDGET = 120 * 1024; // 120KB total across all tools
// Per-tool cap on the full output retained for IOC extraction / advisories.
// Bounds memory when a tool streams a very large output, while staying well
// above where real IOCs sit (e.g. a C2 URL ~25KB into webcrack output).
const IOC_SCAN_CAP = 512 * 1024; // 512KB per tool

/** Per-tool output budgets — tools known to produce large output get tighter limits. */
const TOOL_OUTPUT_BUDGETS: Record<string, number> = {
  capa: 30 * 1024,
  "capa-vv": 30 * 1024,
  floss: 20 * 1024,
  ilspycmd: 15 * 1024,
  pcodedmp: 15 * 1024,
  strings: 15 * 1024,
  rtfdump: 10 * 1024,
  olevba: 30 * 1024,
  oledump: 20 * 1024,
  exiftool: 10 * 1024,
  zipdump: 15 * 1024,
  base64dump: 15 * 1024,
  "js-beautify": 15 * 1024,
  webcrack: 20 * 1024,
  "box-js": 20 * 1024,
  cfr: 15 * 1024,
  jadx: 15 * 1024,
  manalyze: 15 * 1024,
  "tshark-verbose": 30 * 1024,
  "tshark-dns": 15 * 1024,
  "tshark-tls": 15 * 1024,
  "tshark-fingerprint": 15 * 1024,
};

/**
 * Parsing hints for querying saved (oversized) tool output with jq/grep.
 * Every hint is a runnable run_tool command: `%OUTPUT%/<file>` is the sentinel
 * the server resolves to the output directory (a bare `output/<file>` is not
 * shell-resolvable from the samples cwd, so it is never used here).
 */
export const PARSING_HINTS: Record<string, string[]> = {
  capa: [
    "Count capabilities: run_tool command='jq \".rules | keys | length\" \"%OUTPUT%/<file>\"'",
    "List ATT&CK techniques: run_tool command='jq -r \".rules[].attack[].technique\" \"%OUTPUT%/<file>\" | sort -u'",
    "Show specific capability: run_tool command='jq \".rules[\\\"<capability-name>\\\"]\" \"%OUTPUT%/<file>\"'",
  ],
  floss: [
    "Search for URLs: run_tool command='grep -oE \"https?://[^\\\"]+\" \"%OUTPUT%/<file>\" | sort -u'",
    "Search for IPs: run_tool command='grep -oE \"[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+\" \"%OUTPUT%/<file>\" | sort -u'",
    "Find base64 strings: run_tool command='grep -E \"^[A-Za-z0-9+/]{20,}=*$\" \"%OUTPUT%/<file>\"'",
  ],
  olevba: [
    "Show VBA code only: run_tool command='grep -A 100 \"VBA MACRO\" \"%OUTPUT%/<file>\"'",
    "Find suspicious keywords: run_tool command='grep -iE \"shell|exec|powershell|cmd\" \"%OUTPUT%/<file>\"'",
  ],
  strings: [
    "Search for URLs: run_tool command='grep -oE \"https?://[^\\\"]+\" \"%OUTPUT%/<file>\" | sort -u'",
    "Search for paths: run_tool command='grep -E \"[A-Za-z]:\\\\\\\\|/usr/|/etc/\" \"%OUTPUT%/<file>\"'",
  ],
  // pestr output is long and its interesting strings (URLs, paths, mutexes)
  // can sit anywhere, so query the saved file by content rather than paging it.
  pestr: [
    "Search for URLs: run_tool command='grep -oE \"https?://[^\\\"[:space:]]+\" \"%OUTPUT%/<file>\" | sort -u'",
    "Search for IPs: run_tool command='grep -oE \"[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+\" \"%OUTPUT%/<file>\" | sort -u'",
    "Search for paths: run_tool command='grep -E \"[A-Za-z]:\\\\\\\\|/usr/|/etc/\" \"%OUTPUT%/<file>\"'",
  ],
};

export async function handleAnalyzeFile(
  deps: HandlerDeps,
  args: AnalyzeFileArgs
) {
  const startTime = Date.now();
  try {
  const { connector, config } = deps;
  const depth = (args.depth ?? "standard") as DepthTier;

  // Workflow hint for non-default depth
  const workflowHint = depth === "deep"
    ? "TIP: For most files, depth='standard' (the default, ~30-90s) provides sufficient coverage. Use 'deep' only when standard analysis doesn't reveal enough, or for exhaustive investigation."
    : undefined;

  // Validate file path (skip unless --sandbox)
  if (!config.noSandbox) {
    const validation = validateFilePath(args.file, config.samplesDir);
    if (!validation.safe) {
      return formatError("analyze_file", new REMnuxError(
        validation.error || "Invalid file path",
        "INVALID_PATH",
        "validation",
        "Use a relative path within the samples directory",
      ), startTime);
    }
  }

  const { filePath, normalizedFile } = resolveSamplePath(args.file, config.samplesDir, config.mode);
  const perToolTimeout = (args.timeout_per_tool || 60) * 1000;

  // Check file exists before running tools
  const fileError = await checkFileExists(connector, filePath);
  if (fileError) return formatError("analyze_file", fileError, startTime);

  // Step 1: Detect file type
  let fileOutput: string;
  try {
    const result = await connector.execute(["file", filePath], { timeout: 30000 });
    fileOutput = result.stdout?.trim() || "";
    if (!fileOutput) {
      return formatError("analyze_file", new REMnuxError(
        "Could not determine file type (empty `file` output)",
        "EMPTY_OUTPUT",
        "tool_failure",
        "Check that the file exists and is readable",
      ), startTime);
    }
  } catch (error) {
    const msg = `Error running file command: ${error instanceof Error ? error.message : "Unknown error"}`;
    return formatError("analyze_file", new REMnuxError(
      msg,
      "EMPTY_OUTPUT",
      "tool_failure",
      "Check that the file exists and is readable",
    ), startTime);
  }

  // Step 2: Match to category and get tools from registry by tag + depth
  const category = matchFileType(fileOutput, normalizedFile);
  const tag = CATEGORY_TAG_MAP[category.name] ?? "fallback";
  const tools = toolRegistry.byTagAndTier(tag, depth);

  // Step 2b: Run applicable preprocessors
  let analysisPath = filePath;
  const preprocessResults: Array<{ name: string; description: string; outputPath?: string; error?: string }> = [];

  for (const pp of getPreprocessors(category.name)) {
    try {
      const detect = await connector.executeShell(pp.detectCommand(filePath), {
        timeout: 10000,
        cwd: config.samplesDir,
      });
      if (detect.exitCode !== 0) continue; // Not applicable

      const safeFile = args.file.replace(/[^a-zA-Z0-9._-]/g, "_");
      const outPath = `${config.outputDir}/preprocessed-${pp.name}-${safeFile}`;
      const result = await connector.executeShell(pp.processCommand(filePath, outPath), {
        timeout: pp.timeout,
        cwd: config.samplesDir,
      });

      if (result.exitCode === 0) {
        analysisPath = outPath;
        preprocessResults.push({ name: pp.name, description: pp.description, outputPath: outPath });
      } else {
        preprocessResults.push({
          name: pp.name,
          description: pp.description,
          error: result.stderr?.trim() || `Exit code ${result.exitCode}`,
        });
      }
    } catch (error) {
      preprocessResults.push({
        name: pp.name,
        description: pp.description,
        error: error instanceof Error ? error.message : "Unknown error",
      });
    }
  }

  const toolsRun: ToolRun[] = [];
  const toolsFailed: ToolFailed[] = [];
  const toolsSkipped: ToolSkipped[] = [];
  // Full (pre-display-truncation) tool outputs, used for IOC extraction so an
  // indicator that sits past a tool's display budget (e.g. a C2 URL deep in
  // webcrack's deobfuscated output) is still extracted, not just saved to file.
  const fullOutputs: string[] = [];
  // Per-tool copies with the tool's own provenance stripped; the IOC corpus is built from these.
  const iocScanOutputs: string[] = [];
  let totalOutputSize = 0;

  // Step 3: Run each tool
  for (const tool of tools) {
    // Skip tools that require user-supplied arguments (can't auto-run)
    if (tool.requiresUserArgs) {
      toolsSkipped.push({
        name: tool.name,
        command: tool.command,
        invocation: buildInvocationTemplate(tool),
        reason: withNote(
          "Requires user-supplied arguments (use run_tool manually)",
          await absentToolNote(connector, tool.command),
        ),
        skip_type: "requires_user_args",
      });
      continue;
    }

    let cmd: string;
    try {
      cmd = buildCommandFromDefinition(tool, analysisPath, config.outputDir);
    } catch (error) {
      // A tool needs an output dir but none is configured — fail just this tool
      // (per-tool isolation) instead of aborting the whole analyze_file run.
      toolsFailed.push({
        name: tool.name,
        command: tool.command,
        error: error instanceof Error ? error.message : "Unknown error",
      });
      continue;
    }

    // Ensure output directories exist for tools that write to --output-dir
    if (tool.fixedArgs && config.outputDir) {
      const dirIdx = tool.fixedArgs.indexOf("--output-dir");
      if (dirIdx !== -1 && tool.fixedArgs[dirIdx + 1]) {
        const rawDir = tool.fixedArgs[dirIdx + 1];
        // Resolve %OUTPUT% (and legacy /tmp/) the same way buildCommandFromDefinition
        // does, so the dir we pre-create is exactly the dir the command writes to.
        const resolvedDir = resolveOutputPath(rawDir, config.outputDir, tool.name);
        try {
          await connector.execute(["mkdir", "-p", resolvedDir], { timeout: 5000 });
        } catch { /* best effort */ }
      }
    }

    // Use the greater of user-specified timeout and tool's own timeout
    const effectiveTimeout = Math.max(perToolTimeout, (tool.timeout ?? 60) * 1000);

    try {
      const result = await connector.executeShell(cmd, {
        timeout: effectiveTimeout,
        cwd: config.samplesDir,
      });

      // Partial output could read as a clean result, so report the tool as failed.
      if (result.connectionLost) {
        toolsFailed.push({ name: tool.name, command: cmd, error: CONNECTION_LOST_MESSAGE });
        continue;
      }

      let stderr = result.stderr || "";
      stderr = filterStderrNoise(stderr);

      // Detect Python TypeError/AttributeError indicating wrong file type for tool
      // Only trigger when stderr contains Python traceback AND output is minimal
      const isPythonTypeError = result.exitCode !== 0 &&
        /^Traceback \(most recent call last\):/m.test(stderr) &&
        /TypeError|AttributeError|ValueError|KeyError|IndexError|ImportError|ModuleNotFoundError|FileNotFoundError|UnicodeDecodeError/i.test(stderr) &&
        !/command not found/i.test(stderr);

      if (isPythonTypeError) {
        const hint = tool.exitCodeHints?.[result.exitCode] ||
          `Tool encountered error on this file type (${stderr.match(/(?:TypeError|AttributeError|ValueError|KeyError|IndexError|ImportError|ModuleNotFoundError|FileNotFoundError|UnicodeDecodeError)[^\n]*/)?.[0] || "see stderr"})`;
        toolsSkipped.push({
          name: tool.name,
          command: cmd,
          reason: hint,
          skip_type: "not_applicable",
        });
        continue;
      }

      // Detect missing tools — only match shell "command not found" or exit code 127,
      // not tool output that happens to contain "not found" (e.g., pescan "section not found").
      // A tool whose exit code carries a result can exit 127 by chance, so ask its definition.
      const isNotInstalled = (result.exitCode === 127 && exitCodeIsFailure(tool.name, 127)) ||
        /command not found/i.test(stderr) ||
        (result.exitCode !== 0 && /^.*: No such file or directory$/m.test(stderr) && stderr.includes(tool.command));
      if (isNotInstalled) {
        toolsSkipped.push({
          name: tool.name,
          command: cmd,
          reason: withNote(
            "Tool not installed",
            (await missingCommandNotes(connector, result.stderr ?? "")).join(" ") || undefined,
          ),
          skip_type: "not_installed",
        });
        continue;
      }

      // Detect timeout via GNU timeout exit codes (124 = SIGTERM timeout, 137 = SIGKILL)
      const isTimeout = result.exitCode === 124 || result.exitCode === 137;
      if (isTimeout) {
        toolsFailed.push({ name: tool.name, command: cmd, error: "Timed out" });
        continue;
      }

      let output = result.stdout || stderr || "(no output)";
      const fullOutput = output;
      const fullLen = output.length;
      // Per-tool budget, further reduced if approaching total response budget
      const remainingBudget = Math.max(5 * 1024, TOTAL_RESPONSE_BUDGET - totalOutputSize);
      const budget = Math.min(TOOL_OUTPUT_BUDGETS[tool.name] ?? DEFAULT_OUTPUT_BUDGET, remainingBudget);
      const outputTruncated = output.length > budget;
      let savedOutputFile: string | undefined;
      if (outputTruncated) {
        // Save full output to output dir for later retrieval (if under size limit)
        const outFilename = spillFilename(tool.name, args.file);

        // Non-fatal: on any failure the truncation hint simply carries no file reference
        const spill = await saveOversizedOutput(connector, config.outputDir, outFilename, output);
        if (spill.saved) savedOutputFile = outFilename;

        // Build truncation message with optional parsing hints
        const hints = PARSING_HINTS[tool.name]?.map(h => h.replace(/<file>/g, outFilename));
        let truncationMsg: string;
        if (savedOutputFile) {
          truncationMsg = `\n\n[Truncated at ${Math.round(budget / 1024)}KB of ${Math.round(fullLen / 1024)}KB total. Saved in full as %OUTPUT%/${savedOutputFile} (query it with run_tool, or download_file '${savedOutputFile}')]`;
          if (hints && hints.length > 0) {
            truncationMsg += `\n[Query with: ${hints[0]}]`;
          }
        } else if (!spill.saved && spill.reason === "too_large") {
          truncationMsg = `\n\n[Output too large (${Math.round(fullLen / 1024)}KB) to save. Re-run tool with filters.]`;
        } else {
          truncationMsg = `\n\n[Truncated at ${Math.round(budget / 1024)}KB of ${Math.round(fullLen / 1024)}KB total]`;
        }

        output = output.slice(0, budget) + truncationMsg;
      }

      totalOutputSize += output.length;

      // Parse the tool's complete output, never the display copy: the cut loses every
      // finding past the budget, and cut JSON (capa -j) does not parse at all.
      const parsed = parseToolOutput(tool.name, result.stdout || stderr, { targetPath: analysisPath, stderr });

      // A YARA match list is the run's attribution evidence and too small to reach
      // the truncation spill, so save it explicitly: summary mode shows only key lines.
      if (!savedOutputFile && YARA_TOOLS.has(tool.name) && parsed.findings.length > 0) {
        const outFilename = spillFilename(tool.name, args.file);
        const spill = await saveOversizedOutput(connector, config.outputDir, outFilename, fullOutput);
        if (spill.saved) savedOutputFile = outFilename;
      }

      // Check for tool-specific exit code hints
      const extraMetadata: Record<string, unknown> = {};
      const hint = tool.exitCodeHints?.[result.exitCode];
      if (hint) {
        extraMetadata.analyst_note = hint;
      }

      // Extract capa summary from JSON output for compact overview
      if (tool.name === "capa" && tool.outputFormat === "json" && result.stdout) {
        try {
          const capaData = JSON.parse(result.stdout);
          if (capaData.rules) {
            // capa keeps ATT&CK mappings under each rule's meta. A static limitation rule
            // is capa's caveat about its results, not a capability (see the capa parser).
            // Skip what the parser skips (non-object rules, malformed ATT&CK entries), so
            // the summary and the findings count the same rules.
            const rules = capaData.rules as Record<
              string,
              { meta?: { namespace?: string; attack?: unknown } } | null
            >;
            const capabilities = Object.entries(rules).filter(
              ([, r]) =>
                !!r && typeof r === "object" && r.meta?.namespace !== CAPA_STATIC_LIMITATION_NAMESPACE,
            );
            const attackTechniques = [...new Set(
              capabilities
                .flatMap(([, r]) => (Array.isArray(r?.meta?.attack) ? r.meta.attack : []))
                .filter((a): a is { technique: string } => !!a && typeof a === "object" && typeof a.technique === "string")
                .map((a) => a.technique)
            )];
            extraMetadata.capa_summary = {
              capability_count: capabilities.length,
              attack_techniques: attackTechniques,
              top_capabilities: capabilities.slice(0, 10).map(([name]) => name),
            };
          }
        } catch {
          // JSON parse failed, skip summary extraction
        }
      }

      fullOutputs.push(fullOutput.length > IOC_SCAN_CAP ? fullOutput.slice(0, IOC_SCAN_CAP) : fullOutput);
      // Strip the tool's own provenance BEFORE the size cap. capa emits one JSON document, so
      // truncating first would leave unparseable JSON and the provenance would flow through.
      const scanOutput = sanitizeToolOutputForIOCScan(tool.name, fullOutput);
      iocScanOutputs.push(
        scanOutput.length > IOC_SCAN_CAP ? scanOutput.slice(0, IOC_SCAN_CAP) : scanOutput,
      );
      toolsRun.push({
        name: tool.name,
        command: cmd,
        output,
        exit_code: result.exitCode,
        ...(outputTruncated && { truncated: true, full_output_length: fullLen }),
        ...(savedOutputFile && { saved_output_file: savedOutputFile }),
        // Only at exit 0: a tool that exited non-zero refused the file, which is not a parser failure.
        ...(parsed.metadata?.parse_error === true && result.exitCode === 0 && { parse_failed: true }),
        ...(parsed.metadata?.tool_reported_error === true && { tool_reported_error: true }),
        // Judged here from the complete, unfiltered stdout and stderr. The stored output is
        // cut to the budget and keeps stderr only when stdout is empty, and the noise filter
        // drops whole lines by content, so neither can answer this.
        ...(result.exitCode !== 0 &&
          !exitCodeIsFailure(tool.name, result.exitCode, `${result.stdout ?? ""}\n${result.stderr ?? ""}`) &&
          { exit_is_result: true }),
        ...(parsed.parsed && {
          findings: parsed.findings,
          metadata: { ...parsed.metadata, ...extraMetadata },
        }),
        ...(!parsed.parsed && Object.keys(extraMetadata).length > 0 && { metadata: extraMetadata }),
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : "Unknown error";
      if (msg.toLowerCase().includes("timeout")) {
        toolsFailed.push({ name: tool.name, command: cmd, error: "Timed out" });
      } else {
        toolsFailed.push({ name: tool.name, command: cmd, error: msg });
      }
    }
  }

  const combinedOutput = iocScanOutputs.join("\n\n")
    .replace(/^\s*"command":\s*".*"$/gm, "");
  // A hash-shaped value in tool output is almost always one a tool computed (a section hash, the
  // imphash, the file's ssdeep, a decoder's per-chunk MD5), not an indicator found in the sample.
  // Those hashes stay visible in each tool's output, and extract_iocs still reports hashes in text.
  // This also covers the file's own hashes.
  const iocResult = extractIOCs(combinedOutput, {
    excludeTypes: new Set(["md5", "sha1", "sha256", "sha512", "ssdeep"]),
  });

  // Generate triage summary and next steps
  const triageSummary = generateTriageSummary(category.name, toolsRun, iocResult.iocs.length);
  const suggestedNextSteps = generateNextSteps(
    category.name,
    depth,
    toolsRun,
    toolsSkipped,
    iocResult.iocs.length
  );

  // When IOCs were extracted, point at malware-specific OSINT enrichment for them.
  if (iocResult.iocs.length > 0) {
    suggestedNextSteps.push(
      "Enrich the extracted IOCs with external OSINT: call get_osint_guidance for malware-specific triage " +
      "tradecraft (hash-first, disclosure-aware) and a curated catalog of lookup services."
    );
  }

  // Evaluate cross-tool advisories. Use the FULL (pre-display-truncation) output,
  // index-aligned with toolsRun: an advisory signal can sit at the very end of a
  // large output (e.g. box-js prints "Analysis for X timed out." last), which the
  // display-truncated t.output would drop.
  const advisoryContext: AdvisoryContext = {
    toolsRun: toolsRun.map((t, i) => ({
      name: t.name,
      exit_code: t.exit_code,
      output: fullOutputs[i] ?? t.output,
      ...(t.findings && { findings: t.findings }),
    })),
    toolsFailed: toolsFailed.map((t) => ({
      name: t.name,
      error: t.error,
    })),
    category: category.name,
  };
  const advisories = evaluateAdvisories(advisoryContext);

  // Separate capability matches by evidence kind (artifact vs behavior) so the
  // distinction is structural in the output, not just prose. Pure reorganization
  // of capa evidence_types tags — omitted when no tagged capability findings exist.
  const capabilityEvidence = summarizeCapabilityEvidence(toolsRun);

  const analysisGuidance =
    "ARTIFACT vs BEHAVIOR (see the capability_evidence field and each capa finding's evidence_types): a " +
    "capability that matched only on strings/data/imports/structure means that DATA is PRESENT — it is NOT " +
    "evidence the binary executes that behavior. Treat artifact-only matches as leads to verify (are the " +
    "required APIs imported or dynamically resolved? is the data referenced by reachable code? does dynamic " +
    "analysis exercise it?), never as behavioral conclusions. " +
    "IMPORTANT: Many capabilities flagged by analysis tools (API imports like GetProcAddress/VirtualProtect, " +
    "memory operations, TLS sections, anti-debug patterns) are common in BOTH malware and legitimate software. " +
    "Do not assume malicious intent from flagged items alone. For each finding, consider: " +
    "(1) Is this expected for legitimate software of this type? " +
    "(2) Do multiple findings together suggest malicious purpose, or are they individually " +
    "explainable as normal development practices? " +
    "(3) What concrete evidence distinguishes this from a benign program? " +
    "State your confidence level (low/medium/high) and what evidence supports or contradicts a malicious verdict. " +
    "TOOL STATUS (summary mode): 'clean' means the tool's parser read its output and found nothing " +
    "notable. A benign verdict needs other evidence. 'not_assessed' means no parser reads that tool's output, " +
    "so the server did not interpret it. Its key_lines are raw excerpts. 'error' without either flag " +
    "below means the tool exited with a failure code. 'error' with parse_failed " +
    "means the parser could not read the output. 'error' with tool_reported_error means the tool " +
    "exited 0 but reported a failure of its own. " +
    "ATTRIBUTION AND CLASSIFICATION: " +
    "YARA family signatures (yara-forge) indicate resemblance to known families, not confirmed identity — " +
    "signatures can match shared code, libraries, or techniques reused across unrelated families. " +
    "YARA behavioral rules and capa detections flag code patterns, not confirmed runtime behaviors — " +
    "a 'keylogger' rule match means keylogging-related code patterns were detected, but static analysis " +
    "alone cannot confirm the sample actually performs keylogging at runtime. " +
    "When multiple tools converge on a classification, this strengthens the hypothesis " +
    "but does not confirm it. Use 'consistent with' or 'matches patterns associated with' rather than " +
    "'confirms' or 'identified as'. State attribution confidence separately from detection confidence. " +
    "FILENAME IS NOT EVIDENCE: the sample's filename is analyst- or attacker-supplied metadata, not an " +
    "analysis result. A family name, label, or verdict in the filename is at most a lead, never a basis " +
    "for attribution. You may use it to prioritize which hypotheses to test, but confirm or refute it from " +
    "your own findings. If those findings do not independently establish the family through cross-referenced " +
    "signatures, behavior, or code, do not report that family as identified, even when the filename names " +
    "it. Report any filename hint separately and mark it unconfirmed.";

  // Check if output exceeds budget - return summary instead of full output
  if (shouldSummarize(toolsRun)) {
    const summary = generateSummary(
      args.file,
      fileOutput,
      category.name,
      depth,
      triageSummary,
      toolsRun,
      toolsFailed,
      toolsSkipped,
      preprocessResults,
      iocResult.iocs,
      iocResult.summary,
      suggestedNextSteps,
      analysisGuidance,
      workflowHint,
      advisories.length > 0
        ? advisories.map((a) => ({
            priority: a.priority,
            issue: a.issue,
            remediation: a.remediation,
          }))
        : undefined,
    );
    if (capabilityEvidence) summary.capability_evidence = capabilityEvidence;
    return formatResponse("analyze_file", summary, startTime);
  }

  return formatResponse("analyze_file", {
    ...(advisories.length > 0 && {
      action_required: advisories.map((a) => ({
        priority: a.priority,
        issue: a.issue,
        remediation: a.remediation,
      })),
    }),
    file: args.file,
    detected_type: fileOutput,
    matched_category: category.name,
    depth,
    triage_summary: triageSummary,
    ...(capabilityEvidence && { capability_evidence: capabilityEvidence }),
    ...(preprocessResults.length > 0 && { preprocessing: preprocessResults }),
    analysis_guidance: analysisGuidance,
    ...(workflowHint && { workflow_hint: workflowHint }),
    ...(tools.length === 0 && {
      warning: `No tools registered for category "${category.name}" at depth "${depth}". Try depth "deep" or use run_tool directly.`,
    }),
    suggested_next_steps: suggestedNextSteps,
    iocs: iocResult.iocs,
    ioc_summary: iocResult.summary,
    tools_run: toolsRun,
    tools_failed: toolsFailed,
    tools_skipped: toolsSkipped,
  }, startTime);
  } catch (error) {
    return formatError("analyze_file", toREMnuxError(error, deps.config.mode), startTime);
  }
}
