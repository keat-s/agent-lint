/** Severity of a finding. Maps to SARIF levels: high→error, medium→warning, low→note. */
export type Severity = 'high' | 'medium' | 'low';

/** Confidence tier of a rule. Low-confidence rules are disabled by default. */
export type Confidence = 'high' | 'medium' | 'low';

/** Coarse classification of what a tool does when invoked. */
export type SideEffectClass =
  | 'read'
  | 'write'
  | 'destructive'
  | 'exec'
  | 'network-egress'
  | 'unknown';

/** Where the data a tool reads/writes comes from. */
export type DataSourceClass = 'internal' | 'external' | 'unknown';

/** Position of a parsed entity inside a source file. */
export interface SourceLocation {
  /** Path to the file, relative to the scan root. */
  file: string;
  /** JSON-pointer-ish path inside the file, e.g. `/mcpServers/github/tools/0`. */
  jsonPath: string;
  /** 1-based line number, best-effort. */
  line?: number;
}

/** Normalized representation of a single tool exposed to an agent. */
export interface ToolRecord {
  name: string;
  description: string;
  /** Permission scopes granted to the tool (e.g. `repo:read`, `*`). */
  scopes: string[];
  /** Pattern restricting which resources the tool may act on, if any. */
  resourcePattern?: string;
  sideEffect: SideEffectClass;
  dataSource: DataSourceClass;
  /** Names of credentials/secrets referenced by the tool definition. */
  credentialRefs: string[];
  /** Literal values found in the definition that may be inspected for secrets. */
  literals: Array<{ key: string; value: string; jsonPath: string }>;
  /** True if the config explicitly lets this tool run without confirmation. */
  autoApprove: boolean;
  /** True if the config explicitly requires human approval before invocation. */
  requiresApproval: boolean;
  /** Name of the server this tool belongs to, if it came from an MCP config. */
  serverName?: string;
  source: SourceLocation;
}

/** Reference to the package/binary an MCP server is launched from. */
export interface PackageRef {
  /** Launcher, e.g. `npx`, `uvx`, `docker`, or a plain binary path. */
  launcher: string;
  /** Package or image name, without version. */
  name: string;
  /** Raw version spec as written (`1.2.3`, `latest`, `^1.0.0`, `#main`, ...). */
  versionSpec?: string;
  /** True when the spec resolves to exactly one immutable artifact. */
  pinned: boolean;
}

/** Normalized representation of an MCP server definition. */
export interface ServerRecord {
  name: string;
  command?: string;
  args: string[];
  packageRef?: PackageRef;
  transport: 'stdio' | 'http' | 'sse' | 'websocket' | 'unknown';
  /** Remote URL or local bind address for network transports. */
  url?: string;
  /** Host portion the server binds/connects to, lower-cased. */
  host?: string;
  /** Origin/host allow-list, when the config declares one. */
  allowedOrigins?: string[];
  env: Record<string, string>;
  /** Tool names the client is configured to run without confirmation. */
  autoApproveTools: string[];
  tools: ToolRecord[];
  source: SourceLocation;
}

/** Everything the adapters extracted from one scan — input to the rule engine. */
export interface ScanModel {
  servers: ServerRecord[];
  /** All tools, including those nested under servers. */
  tools: ToolRecord[];
  /** Files that contributed to the model, relative to the scan root. */
  files: string[];
}

/** A single problem reported by a rule. */
export interface Finding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  confidence: Confidence;
  owasp: string[];
  message: string;
  remediation: string;
  location: SourceLocation;
  /** Stable hash used by baseline files to suppress accepted findings. */
  fingerprint: string;
}

/** Static metadata shared by every rule module. */
export interface RuleMeta {
  id: string;
  name: string;
  shortDescription: string;
  severity: Severity;
  confidence: Confidence;
  /** OWASP LLM Top 10 / Agentic Top 10 identifiers, e.g. `LLM06`. */
  owasp: string[];
  /** Low-confidence rules ship with `defaultEnabled: false`. */
  defaultEnabled: boolean;
}

/** Partial finding returned by rule check functions; the engine fills the rest. */
export interface RuleFinding {
  message: string;
  remediation: string;
  location: SourceLocation;
}

/** A rule module: metadata plus a pure check function over the scan model. */
export interface Rule {
  meta: RuleMeta;
  check(model: ScanModel): RuleFinding[];
}
