import {
  POLICY_VERSION,
  calculatePostureScore,
  evaluateMaturityProfile,
  exportSarif,
  redactSecrets,
  sanitizeStructure,
  scopeAllowsRequest,
  validateReadOnlyRequest,
  validateScope,
  type CheckStatus,
  type PostureFinding,
} from "./rikkaEngine";
import wstgRegistry from "../../../standards/owasp-wstg-v42.json";

const SERVER_INFO = {
  name: "rikka-mcp",
  version: POLICY_VERSION,
  title: "Rikka Security Audit Guard & 4D Fair Evaluator",
};

const SUPPORTED_PROTOCOL_VERSION = "2025-03-26";
const MAX_BODY_BYTES = 262_144; // 256 KB

interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: Record<string, unknown>;
}

const TOOL_DEFINITIONS = [
  {
    name: "rikka_evaluate_posture",
    description:
      "Deterministically compute Rikka 6-domain security posture score (0-100, grade A+-F), domain coverage, and verified hard-caps from findings and domain checks.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        findings: {
          type: "array",
          description: "Array of finding objects (severity, cvss_v31_score, confidence, verified, tags).",
          items: { type: "object" },
        },
        domain_checks: {
          type: "object",
          description: "Optional map of domain_id -> array of {status: pass|fail|not_applicable|not_tested}.",
        },
        out_of_scope_domains: {
          type: "array",
          description: "Optional list of out-of-scope domain IDs (e.g. ['capacity_resilience']).",
          items: { type: "string" },
        },
      },
      required: ["findings"],
    },
  },
  {
    name: "rikka_evaluate_maturity",
    description:
      "Evaluate Rikka RIKKA-ARCH-01 4-Dimensional Fair Security Profile: Asset Complexity Class (C0-C3), Engineering Maturity (L0-L3), Automated-Threat Resilience, and Production Fitness / Remediation Strategy.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        signals: {
          type: "object",
          description: "RIKKA-ARCH-01 signal dictionary (target_type, files_scanned, endpoints_count, has_database, has_auth, modern_supported_framework, anti_patterns, etc.).",
        },
      },
      required: ["signals"],
    },
  },
  {
    name: "rikka_check_scope",
    description:
      "Validate a Rikka engagement scope manifest and/or check whether a specific HTTP method and URL are permitted under fail-closed read-only rules.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        scope: {
          type: "object",
          description: "Optional scope manifest object matching schemas/scope.schema.json.",
        },
        url: {
          type: "string",
          description: "Optional target URL to check against scope and read-only path guard.",
        },
        method: {
          type: "string",
          description: "Optional HTTP method (GET, HEAD, OPTIONS).",
          default: "GET",
        },
      },
    },
  },
  {
    name: "rikka_redact_telemetry",
    description:
      "Deterministically redact technical credentials and secrets (Bearer/Basic tokens, JWTs, API keys, passwords, cookies, private keys, and sensitive credential keys) from raw text or structured JSON audit telemetry. Note: this tool targets technical secrets only and does not redact general PII—personal names, email addresses, and other non-secret fields present in submitted audit telemetry are preserved and returned in the response.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Optional raw audit telemetry text to redact credentials from.",
        },
        data: {
          type: "object",
          additionalProperties: true,
          description: "Optional structured JSON object to redact credentials from (nested objects and arrays are sanitized recursively).",
        },
      },
    },
  },
  {
    name: "rikka_export_sarif",
    description:
      "Convert Rikka findings into a secret-redacted OASIS SARIF v2.1.0 report.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        findings: {
          type: "array",
          description: "Array of Rikka finding objects.",
          items: { type: "object" },
        },
        target_uri: {
          type: "string",
          description: "Primary target base URI.",
        },
      },
      required: ["findings", "target_uri"],
    },
  },
  {
    name: "rikka_lookup_wstg",
    description:
      "Search and inspect controls in the OWASP WSTG v4.2 & Rikka Extension Registry (e.g. WSTG-ATHZ-02, RIKKA-ARCH-01, RIKKA-AI-01, RIKKA-SUP-01).",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Optional control ID, keyword, or category filter.",
        },
      },
    },
  },
] as const;

function corsHeaders(origin: string | null): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": origin ?? "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id, Authorization",
    "Access-Control-Expose-Headers": "Mcp-Session-Id",
  };
}

function jsonResponse(
  payload: unknown,
  status = 200,
  origin: string | null = null,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders(origin),
      ...extraHeaders,
    },
  });
}

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
  origin: string | null
): Response {
  return jsonResponse({ jsonrpc: "2.0", id, error: { code, message } }, 200, origin);
}

function executeTool(name: string, args: Record<string, unknown>): Record<string, unknown> {
  switch (name) {
    case "rikka_evaluate_posture": {
      const findings = Array.isArray(args.findings) ? (args.findings as PostureFinding[]) : [];
      const domainChecks =
        args.domain_checks && typeof args.domain_checks === "object"
          ? (args.domain_checks as Record<string, readonly CheckStatus[] | null | undefined>)
          : {};
      const outOfScope = Array.isArray(args.out_of_scope_domains)
        ? args.out_of_scope_domains.map(String)
        : [];
      for (const dom of outOfScope) {
        if (!(dom in domainChecks)) {
          domainChecks[dom] = null;
        }
      }
      return calculatePostureScore(domainChecks, true, {}, findings) as unknown as Record<string, unknown>;
    }

    case "rikka_evaluate_maturity": {
      const signals =
        args.signals && typeof args.signals === "object"
          ? (args.signals as Record<string, unknown>)
          : {};
      return evaluateMaturityProfile(signals) as unknown as Record<string, unknown>;
    }

    case "rikka_check_scope": {
      const scope =
        args.scope && typeof args.scope === "object"
          ? (args.scope as Record<string, unknown>)
          : null;
      const url = typeof args.url === "string" ? args.url.trim() : "";
      const method = typeof args.method === "string" ? args.method.trim().toUpperCase() : "GET";

      const scopeErrors = scope ? validateScope(scope) : [];
      const urlAllowed = scope && url ? scopeAllowsRequest(scope, method, url) : null;
      let readOnlyCheck: ReturnType<typeof validateReadOnlyRequest> = null;
      if (url) {
        try {
          const parsedHost = new URL(url).hostname;
          const hosts = scope && Array.isArray(scope.allowed_hosts)
            ? scope.allowed_hosts.map(String)
            : [parsedHost];
          readOnlyCheck = validateReadOnlyRequest(method, url, hosts);
        } catch {
          readOnlyCheck = null;
        }
      }

      return {
        policy_version: POLICY_VERSION,
        scope_valid: scope ? scopeErrors.length === 0 : null,
        scope_errors: scopeErrors,
        scope_allows_request: urlAllowed,
        read_only_guard: readOnlyCheck,
      };
    }

    case "rikka_redact_telemetry": {
      const text = typeof args.text === "string" ? redactSecrets(args.text) : null;
      const data = args.data !== undefined ? sanitizeStructure(args.data) : null;
      return {
        policy_version: POLICY_VERSION,
        redacted_text: text,
        redacted_data: data,
      };
    }

    case "rikka_export_sarif": {
      const findings = Array.isArray(args.findings)
        ? (args.findings as Array<Record<string, unknown>>)
        : [];
      const targetUri = typeof args.target_uri === "string" ? args.target_uri : "https://example.invalid";
      return exportSarif(findings, targetUri) as unknown as Record<string, unknown>;
    }

    case "rikka_lookup_wstg": {
      const q = typeof args.query === "string" ? args.query.trim().toLowerCase() : "";
      const rawControls = (wstgRegistry as Record<string, unknown>).controls;
      const controls = Array.isArray(rawControls) ? rawControls : [];
      const matched = q
        ? controls.filter((c) => JSON.stringify(c).toLowerCase().includes(q))
        : controls;
      return {
        policy_version: POLICY_VERSION,
        total_matched: matched.length,
        controls: matched.slice(0, 25),
      };
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export default {
  async fetch(request: Request): Promise<Response> {
    const origin = request.headers.get("Origin");
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    const isGetOrHead = request.method === "GET" || request.method === "HEAD";

    if (isGetOrHead && (url.pathname === "/" || url.pathname === "/health")) {
      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(origin) } });
      }
      return jsonResponse(
        {
          status: "ok",
          server: SERVER_INFO,
          mcp_endpoint: `${url.origin}/mcp`,
          tools_count: TOOL_DEFINITIONS.length,
          non_destructive_only: true,
        },
        200,
        origin
      );
    }

    if (isGetOrHead && url.pathname === "/.well-known/openai-apps-challenge") {
      return new Response(request.method === "HEAD" ? null : "yeJcTRoiiVPm0s-ac6pyRQ-18EurMqYEBIbk0mZjdK8", {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    if (isGetOrHead && (url.pathname === "/privacy" || url.pathname === "/terms" || url.pathname === "/support")) {
      const pageContent: Record<string, { title: string; body: string }> = {
        "/privacy": {
          title: "Rikka — Privacy Policy",
          body: [
            `<p class="meta"><strong>Effective / Last Updated:</strong> January 1, 2027 &middot; <strong>Service:</strong> <code>rikka.ionixeternalstudio.co.id</code></p>`,
            `<p><strong>Rikka MCP</strong> is a stateless, non-destructive security audit evaluation server providing posture scoring, 4D maturity evaluation, read-only scope validation, credential redaction, SARIF export, and OWASP WSTG v4.2 control lookups.</p>`,
            `<h2>1. Data Processed in Tool Requests</h2>`,
            `<p>When you invoke Rikka MCP tools, the server processes only the inputs you explicitly submit in each request (such as security findings, HTTP headers, configuration metadata, or audit telemetry text and JSON). Depending on what you include in your submission, audit telemetry may contain personally identifiable information (PII) such as <strong>names, email addresses, usernames, or IP addresses</strong>.</p>`,
            `<h2>2. Telemetry Redaction Tool (<code>rikka_redact_telemetry</code>) — Important Disclosure</h2>`,
            `<div class="callout"><p><strong>Scope of Redaction:</strong> <code>rikka_redact_telemetry</code> is designed specifically to redact <em>technical secrets and authentication credentials</em> (such as Bearer/Basic tokens, JWTs, API keys, passwords, cookies, private keys, and credential-named fields). <strong>It does not redact general personal information (PII).</strong></p><p><strong>Names and Email Addresses Returned:</strong> If your submitted audit telemetry contains personal identifiers—specifically <strong>names and email addresses</strong> (for example, author names, user records, or email addresses inside log lines or JSON fields)—<code>rikka_redact_telemetry</code> <strong>preserves and returns those names and email addresses verbatim</strong> in the tool response (<code>redacted_text</code> and <code>redacted_data</code>).</p><p>If your workflow requires removing personal names, email addresses, or other PII, please strip or anonymize them before submitting telemetry to Rikka MCP.</p></div>`,
            `<h2>3. Stateless Execution, Storage &amp; Retention</h2>`,
            `<ul><li><strong>No Persistent Storage:</strong> All tool evaluations execute strictly in-memory. Rikka MCP maintains no databases, user accounts, cookies, or persistent storage for submitted payloads.</li><li><strong>No Application Payload Logging:</strong> Rikka's application code does not log, archive, or retain submitted audit telemetry, findings, names, email addresses, or tool outputs after the HTTP response completes.</li><li><strong>Infrastructure Transport Metadata:</strong> The server runs on Cloudflare Workers. Standard transient edge network metadata (such as HTTP method, path, status code, latency, and connection telemetry) may be processed by Cloudflare to route requests and mitigate abuse, governed by Cloudflare's Privacy Policy.</li></ul>`,
            `<h2>4. Data Sharing &amp; Third Parties</h2>`,
            `<p>Rikka MCP does not sell, rent, or share submitted payloads with third parties, advertisers, or analytics trackers. Tool outputs are returned solely to the invoking MCP client (such as ChatGPT).</p>`,
            `<h2>5. User Control &amp; Contact</h2>`,
            `<p>Because Rikka MCP does not store personal data persistently, you maintain full control over what data is submitted per request. For privacy questions or security reports, contact us at <a href="https://github.com/ubenwisnu/rikka/issues">github.com/ubenwisnu/rikka/issues</a>.</p>`,
          ].join(""),
        },
        "/terms": {
          title: "Rikka — Terms of Service",
          body: "<p><strong>Rikka</strong> is distributed under the MIT License for authorized, non-destructive security audit planning, posture scoring, and defensive governance only. Users must obtain explicit written authorization before scanning or testing any target system. Unauthorized or destructive testing is strictly prohibited.</p><p>Repository: <a href=\"https://github.com/ubenwisnu/rikka\">github.com/ubenwisnu/rikka</a></p>",
        },
        "/support": {
          title: "Rikka — Support",
          body: "<p>For documentation, bug reports, security disclosures, or integration support for <strong>Rikka</strong> and <code>rikka-mcp</code>:</p><ul><li>GitHub Repository: <a href=\"https://github.com/ubenwisnu/rikka\">github.com/ubenwisnu/rikka</a></li><li>Issue Tracker: <a href=\"https://github.com/ubenwisnu/rikka/issues\">github.com/ubenwisnu/rikka/issues</a></li><li>Privacy Policy: <a href=\"/privacy\">/privacy</a></li><li>MCP Health: <a href=\"/health\">/health</a></li></ul>",
        },
      };
      const page = pageContent[url.pathname];
      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${page.title}</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:740px;margin:36px auto;padding:0 18px 40px;line-height:1.65;color:#111827;background:#fff}h1{font-size:1.65rem;margin-bottom:.5rem}h2{font-size:1.1rem;margin-top:1.5rem;margin-bottom:.4rem;color:#0f172a}.meta{color:#475569;font-size:.9rem;margin-bottom:1.25rem}code{background:#f1f5f9;padding:2px 6px;border-radius:4px;font-size:.9em}.callout{background:#f8fafc;border:1px solid #cbd5e1;border-left:4px solid #0f172a;border-radius:6px;padding:12px 16px;margin:12px 0}.callout p:first-child{margin-top:0}.callout p:last-child{margin-bottom:0}ul{padding-left:1.25rem}li{margin-bottom:.45rem}a{color:#1d4ed8}</style></head><body><h1>${page.title}</h1>${page.body}</body></html>`;
      return new Response(request.method === "HEAD" ? null : html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    }

    if (request.method === "POST" && (url.pathname === "/mcp" || url.pathname === "/")) {
      const rawBody = await request.text();
      if (rawBody.length > MAX_BODY_BYTES) {
        return rpcError(null, -32600, "Request payload exceeds 256 KB limit.", origin);
      }

      let rpc: JsonRpcRequest;
      try {
        rpc = JSON.parse(rawBody) as JsonRpcRequest;
      } catch {
        return rpcError(null, -32700, "Parse error: invalid JSON.", origin);
      }

      const id = rpc.id ?? null;
      const method = typeof rpc.method === "string" ? rpc.method : "";
      const params = rpc.params && typeof rpc.params === "object" ? rpc.params : {};

      if (method === "notifications/initialized" || method === "notifications/cancelled") {
        return new Response(null, { status: 202, headers: corsHeaders(origin) });
      }

      if (method === "initialize") {
        const sessionId = crypto.randomUUID();
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: SUPPORTED_PROTOCOL_VERSION,
              capabilities: {
                tools: { listChanged: false },
              },
              serverInfo: SERVER_INFO,
            },
          },
          200,
          origin,
          { "Mcp-Session-Id": sessionId }
        );
      }

      if (method === "ping") {
        return jsonResponse({ jsonrpc: "2.0", id, result: {} }, 200, origin);
      }

      if (method === "tools/list") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id,
            result: { tools: TOOL_DEFINITIONS },
          },
          200,
          origin
        );
      }

      if (method === "tools/call") {
        const toolName = typeof params.name === "string" ? params.name : "";
        const toolArgs =
          params.arguments && typeof params.arguments === "object"
            ? (params.arguments as Record<string, unknown>)
            : {};

        try {
          const resultObj = executeTool(toolName, toolArgs);
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id,
              result: {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify(resultObj, null, 2),
                  },
                ],
                structuredContent: resultObj,
                isError: false,
              },
            },
            200,
            origin
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : "Tool execution failed";
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{ type: "text", text: msg }],
                isError: true,
              },
            },
            200,
            origin
          );
        }
      }

      return rpcError(id, -32601, `Method not found: ${method}`, origin);
    }

    return jsonResponse({ error: "Not found" }, 404, origin);
  },
};
