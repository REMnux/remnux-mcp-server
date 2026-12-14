import { z } from "zod";

export const runToolSchema = z.object({
  command: z.string().describe(
    "Command to execute (can include pipes, e.g., 'strings /home/remnux/files/samples/sample.exe | grep -i password'; " +
    "commands run in the user's home, so name samples by absolute path or via input_file). " +
    "The server returns stdout whole up to 102,400 characters, so a trailing '| head -N' or '| tail -N' only " +
    "discards lines you would otherwise receive; narrow by content with grep when you want a subset. " +
    "If a response sets truncated: true, follow its truncation_notice: the captured stdout is saved in the output " +
    "directory as stdout_saved_file when an output directory is configured, and the notice gives a sed -n recipe on " +
    "that file (or a redirect recipe) using %OUTPUT%/<file>, which the server replaces with that directory."
  ),
  input_file: z.string().optional().describe(
    "Input file path (relative to samples dir, or absolute path in local mode), appended as the final argument " +
    "of the whole command, after any pipe, so in a pipeline it reaches the last stage (e.g. head), not the tool. " +
    "When piping, put the sample's absolute path inline in command and omit input_file (list_files reports the " +
    "samples directory path; without input_file the command does not run in the samples directory)."
  ),
  timeout: z.number().optional().describe("Timeout in seconds (default: 300)"),
});
export type RunToolArgs = z.infer<typeof runToolSchema>;

export const getFileInfoSchema = z.object({
  file: z.string().describe("File path relative to samples directory, or absolute path in local mode"),
});
export type GetFileInfoArgs = z.infer<typeof getFileInfoSchema>;

export const listFilesSchema = z.object({
  directory: z.enum(["samples", "output"]).default("samples").describe("Which directory to list"),
});
export type ListFilesArgs = z.infer<typeof listFilesSchema>;

export const extractArchiveSchema = z.object({
  archive_file: z.string().describe("Path to archive file relative to samples directory (e.g., 'sample.zip')"),
  password: z.string().optional().describe("Optional password to try first. If not provided, tries common passwords from built-in list."),
  output_subdir: z.string().optional().describe("Optional subdirectory name for extracted files. Defaults to archive filename without extension."),
});
export type ExtractArchiveArgs = z.infer<typeof extractArchiveSchema>;

export const uploadFromHostSchema = z.object({
  host_path: z.string().describe("Absolute path to the file on the machine where the MCP server runs (not the remote client in HTTP deployments). When the server is started with --sandbox, the resolved path must reside inside the configured --ingest-root (defaults to the samples directory)."),
  filename: z.string().optional().describe("Override filename in samples dir (defaults to basename of host_path)"),
  overwrite: z.boolean().optional().default(false).describe("Whether to overwrite if file exists. Default: false"),
});
export type UploadFromHostArgs = z.infer<typeof uploadFromHostSchema>;

export const downloadFileSchema = z.object({
  file_path: z.string().describe("File path relative to the output directory"),
  output_path: z.string().describe(
    "Existing directory on the machine where the MCP server runs, to save the downloaded file in. " +
    "When the server is started with --sandbox, it must reside inside the configured --ingest-root " +
    "(defaults to the samples directory)."
  ),
  archive: z.boolean().optional().default(true).describe(
    "Wrap the file in a password-protected archive before transfer (default: true). " +
    "Protects against AV/EDR triggers on the host. Pass false for harmless files like text reports."
  ),
  overwrite: z.boolean().optional().default(false).describe(
    "Replace an existing file at the destination (default: false). A destination that is a symlink is " +
    "refused regardless."
  ),
});
export type DownloadFileArgs = z.input<typeof downloadFileSchema>;

export const analyzeFileSchema = z.object({
  file: z.string().describe("Filename relative to samples directory, or absolute path in local mode"),
  timeout_per_tool: z.number().optional().describe("Timeout per tool in seconds (default: 60)"),
  depth: z.enum(["quick", "standard", "deep"]).optional().default("standard").describe(
    "Analysis depth. 'quick' (~5-15s): fast triage. 'standard' (~30-90s, default): comprehensive analysis. 'deep' (~2-5min): exhaustive. Use 'deep' only when 'standard' isn't enough."
  ),
});
export type AnalyzeFileArgs = z.input<typeof analyzeFileSchema>;

export const checkToolsSchema = z.object({});
export type CheckToolsArgs = z.infer<typeof checkToolsSchema>;

export const getServerInfoSchema = z.object({});
export type GetServerInfoArgs = z.infer<typeof getServerInfoSchema>;

export const suggestToolsSchema = z.object({
  file: z.string().describe("Filename relative to samples directory, or absolute path in local mode"),
  depth: z.enum(["quick", "standard", "deep"]).optional().default("standard").describe(
    "Filter recommendations by depth tier: 'quick' (triage only), 'standard' (default), 'deep' (all tools)"
  ),
});
export type SuggestToolsArgs = z.input<typeof suggestToolsSchema>;

export const downloadFromUrlSchema = z.object({
  url: z.string().url().describe("URL to download (http or https only)"),
  filename: z.string().optional().describe(
    "Override filename in samples dir. If omitted, derived from URL path."
  ),
  headers: z.array(z.string()).optional().describe(
    "Custom HTTP headers as 'Name: value' strings. " +
    "Example: ['User-Agent: Mozilla/5.0', 'X-Auth-Token: abc123']"
  ),
  method: z.enum(["curl", "thug"]).optional().default("curl").describe(
    "Download method. 'curl' (default) for direct HTTP download. " +
    "'thug' for sites requiring JavaScript execution (uses the thug honeyclient, which stock arm64 REMnux does not include)."
  ),
  overwrite: z.boolean().optional().default(false).describe(
    "Whether to overwrite if file exists. Default: false"
  ),
  timeout: z.number().optional().describe(
    "Download timeout in seconds (default: server timeout)"
  ),
});
export type DownloadFromUrlArgs = z.input<typeof downloadFromUrlSchema>;

export const getToolHelpSchema = z.object({
  tool: z.string().describe(
    "Tool name (e.g., 'capa', 'pdfid.py', 'olevba'). Returns the tool's --help output."
  ),
});
export type GetToolHelpArgs = z.infer<typeof getToolHelpSchema>;

export const extractIOCsSchema = z.object({
  text: z.string().describe("Text to extract IOCs from (e.g., output from run_tool or analyze_file)"),
  include_noise: z.boolean().optional().default(false).describe("Include low-confidence known-good IOCs"),
  include_private_ips: z.boolean().optional().default(false).describe("Include private/internal IP addresses (10.x, 172.16-31.x, 192.168.x)"),
});
export type ExtractIOCsArgs = z.infer<typeof extractIOCsSchema>;

export const getReportTemplateSchema = z.object({});
export type GetReportTemplateArgs = z.infer<typeof getReportTemplateSchema>;

export const getReportGuidanceSchema = z.object({
  topic: z.enum([
    "all",
    "sections",
    "confidence",
    "capabilities",
    "pyramid_of_pain",
    "anti_patterns",
    "review",
    "writing",
    "frameworks",
    "profiles",
    "triage_checklist",
  ]).optional().default("all").describe(
    "Which slice of guidance to return. 'all' (default) returns the full writing-guidelines digest; " +
    "narrow to 'sections', 'confidence', 'capabilities', 'pyramid_of_pain', 'anti_patterns', " +
    "'review', 'writing', 'frameworks', or 'profiles' to reduce size. " +
    "'triage_checklist' returns the pre-claim triage discipline checklist (artifact-vs-behavior gates to pass " +
    "before drawing a behavioral conclusion) — useful at the START of an analysis, not just when writing up."
  ),
});
export type GetReportGuidanceArgs = z.input<typeof getReportGuidanceSchema>;

export const getOsintGuidanceSchema = z.object({
  topic: z.enum([
    "all",
    "tradecraft",
    "workflow",
    "access",
    "resources",
  ]).optional().default("all").describe(
    "Which slice of guidance prose to return. 'all' (default) returns tradecraft + workflow + access guidance " +
    "plus a CONDENSED resource catalog. 'tradecraft' returns the OPSEC principles, 'workflow' the per-IOC " +
    "decision tree, 'access' the free-vs-paid handling, 'resources' the FULL catalog with per-entry detail. " +
    "Lean flow for a real sample: call once with 'all' for prose plus a condensed index, then 'resources' with " +
    "an ioc_type per indicator type for detail without re-emitting the prose."
  ),
  ioc_type: z.enum([
    "hash",
    "url",
    "domain",
    "ip",
    "family",
    "host_artifact",
  ]).optional().describe(
    "Optional. When set, narrows the resource catalog to full-detail entries relevant to that IOC type. " +
    "Orthogonal to `topic` (which selects the prose): `topic` picks guidance, `ioc_type` picks catalog rows."
  ),
});
export type GetOsintGuidanceArgs = z.input<typeof getOsintGuidanceSchema>;

export const checkBehaviorPrerequisitesSchema = z.object({
  file: z.string().describe("Filename relative to the samples directory, or an absolute path in local mode."),
  behavior: z.string().optional().describe(
    "Behavior to check (omit to scan ALL known behaviors). One of: clipboard_hijacking, http_c2_wininet, " +
    "winhttp_c2, socket_c2, process_injection_remote, process_injection_self, registry_persistence_run, " +
    "lnk_persistence, browser_credential_theft, screen_capture, keylog_polling, keylog_hook, network_share_enum."
  ),
});
export type CheckBehaviorPrerequisitesArgs = z.infer<typeof checkBehaviorPrerequisitesSchema>;

export const verifyStringUsageSchema = z.object({
  file: z.string().describe("Filename relative to the samples directory, or an absolute path in local mode."),
  query: z.string().describe("The string (or substring) to locate in the binary and cross-reference against code."),
  depth: z.enum(["standard", "deep"]).optional().describe(
    "Analysis depth: 'standard' (radare2 aa; aar, plus aae emulation for non-x86 code — default) or 'deep' (aaa — slower, more thorough)."
  ),
  max_matches: z.number().optional().describe("Cap on the number of distinct matching strings to classify (default 50)."),
});
export type VerifyStringUsageArgs = z.infer<typeof verifyStringUsageSchema>;

export const compareFilesSchema = z.object({
  file_a: z.string().describe("First file (relative to the samples directory, or absolute in local mode)."),
  file_b: z.string().describe("Second file to compare against file_a."),
  depth: z.enum(["quick", "standard"]).optional().describe(
    "'standard' (default) includes a capa capability diff (slower — runs capa on both files); 'quick' skips capa (imports/sections/compiler/entropy only)."
  ),
});
export type CompareFilesArgs = z.infer<typeof compareFilesSchema>;
