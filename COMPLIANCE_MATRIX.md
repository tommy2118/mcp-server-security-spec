# MCP Specification Compliance Matrix

**Date:** 2026-12-23
**Spec Version:** 0.2.0

This matrix maps official MCP specification requirements (version 2026-07-28, and earlier versions where a line says so) to the MCP Server Security Specification (SPEC.md) and tracks compliance status for thin adapter servers (servers that proxy to a backend API with no shell, filesystem, or code evaluation surface).

---

## Tools

| MCP Spec Requirement | Source | This Spec | Thin Adapter Status | Notes |
|----------------------|--------|-----------|---------------------|-------|
| Every tool MUST define an `input_schema` | MCP Spec: Tools | 3.1 | Compliant | All tools define input schemas with types and required fields. |
| Validate all tool inputs against schema | MCP Spec: Tools | 3.1, 3.2 | Partial | Schema validation is in place. `additionalProperties: false` is not consistently set. `maxLength` and `maxItems` missing on many parameters. See Gap 4. |
| Implement access controls on tools | MCP Spec: Security | 7.3, 7.4 | Partial | Backend delegates authorization via API. No tool-level visibility controls or per-category enable/disable. |
| Rate limit tool invocations | MCP Spec: Security | 4.6 | Not Implemented | No per-tool, per-client, or global rate limiting. See Gap 2. |
| Sanitize tool outputs | MCP Spec: Security | 5.1, 5.2 | Implemented | Error handling sanitizes error responses. HTML stripping and credential redaction in output formatting. |
| Return input validation errors as tool execution errors (`isError: true`) | MCP Spec: Tools | 5.5 | Not assessed | Verify that tool arguments that fail validation do not return `-32602`. |
| Support JSON Schema 2020-12, and return an error for an unsupported version (MUST) | MCP Spec: Base Protocol | 3.1 | Not assessed | Verify the default version of the validator. |
| Do not mark sensitive parameters with `x-mcp-header` (SHOULD NOT) | MCP Spec: Tools | 3.1 | N/A | Applies to servers that use `x-mcp-header`. |
| Do not automatically open network addresses from `$ref` (MUST NOT) | MCP Spec: Base Protocol | 3.1 | Not assessed | Verify the validator's settings. |
| Include tool annotations | MCP Spec: Tools | 4.3 | Not Implemented | No `readOnlyHint`, `destructiveHint`, `idempotentHint`, or `openWorldHint` on any tool. See Gap 1. |
| Tool names MUST be unique within server | MCP Spec: Tools | 4.1 | Compliant | All tools use a namespace prefix with unique names. |
| Tool descriptions MUST accurately describe behavior | MCP Spec: Tools | 4.2 | Partial | Descriptions exist but have not been audited for instruction-like patterns. See Gap 6. |
| Tools MUST NOT expose sensitive operations without confirmation | MCP Spec: Security | 7.3 | Partial | Destructive tools exist but lack additional authorization gates. Backend enforces authorization. |

---

## Transport

| MCP Spec Requirement | Source | This Spec | Thin Adapter Status | Notes |
|----------------------|--------|-----------|---------------------|-------|
| Validate `Origin` header (HTTP transport) | MCP Spec: Transport | 6.2 | N/A | Stdio-only servers do not expose HTTP endpoints. |
| Bind to localhost for local HTTP servers | MCP Spec: Transport | 6.2 | N/A | Stdio-only servers do not expose HTTP endpoints. |
| Do not rely on earlier requests over the same connection | MCP Spec: Base Protocol | 6.1, 6.2 | Not assessed | Applies to stdio and HTTP servers. |
| Reject requests whose metadata headers and body differ | MCP Spec: Transport | 6.2 | N/A | Applies only to HTTP servers. |
| Reject protocol versions that the server does not support | MCP Spec: Versioning | 6.2 | N/A | Applies only to HTTP servers in SPEC.md. The operator must also choose a minimum version, which MCP does not require. |
| Protect the integrity of `requestState`, and reject a value that fails verification | MCP Spec: Multi Round-Trip Requests | 2.2 | Not assessed | Applies to stdio and HTTP servers that use `requestState` for authorization, resource access, or business logic. |
| Bind `requestState` to the user, a short expiry, and the original request | MCP Spec: Multi Round-Trip Requests | 2.2 | Not assessed | MCP says SHOULD. This specification says MUST. |
| Enforce single use of `requestState` on the server, where it is necessary | MCP Spec: Multi Round-Trip Requests | 2.2 | Not assessed | Applies only to state that can be used only once. |
| Do not accept a state handle as authentication | MCP Spec: Security Best Practices | 2.2 | Not assessed | MCP recommends that a handle is bound to its user. This specification requires it, except for a handle that is shared on purpose and has a permission check on each use. |
| Do not use `clientInfo` for security decisions | MCP Spec: Base Protocol | 4.6, 7.3, 9.3 | Not assessed | MCP says SHOULD NOT. This specification says MUST NOT. |
| Use cryptographically secure session IDs | MCP Spec: Transport | Appendix B.2 | N/A | Applies only to HTTP servers that accept a protocol version earlier than MCP 2026-07-28 and assign session IDs. |
| Include `Mcp-Session-Id` header in the `initialize` response | MCP Spec: Transport | Appendix B.2 | N/A | Applies only to HTTP servers that accept a protocol version earlier than MCP 2026-07-28 and assign session IDs. |
| Implement session expiration | This specification | Appendix B.2 | N/A | Applies only to HTTP servers that accept a protocol version earlier than MCP 2026-07-28 and assign session IDs. |
| Use TLS in production | MCP Spec: Transport | 6.2, 8.3 | Implemented | HTTPS enforced for backend connections via startup validation. |
| Stdio: read from stdin, write to stdout only | MCP Spec: Transport | 6.1 | Compliant | Clean stdio setup in server entrypoint. |
| Stdio: no network listeners | MCP Spec: Transport | 6.1 | Compliant | No HTTP ports or sockets opened. |
| Stdio: diagnostic output to stderr only | MCP Spec: Transport | 6.1 | Compliant | No non-MCP content written to stdout. |
| One transport per server process | MCP Spec: Transport | 6.3 | Compliant | Single stdio transport configured at the call site. |

---

## Authentication

| MCP Spec Requirement | Source | This Spec | Thin Adapter Status | Notes |
|----------------------|--------|-----------|---------------------|-------|
| OAuth 2.1 with PKCE for HTTP transport | MCP Spec: Auth | 7.1 | N/A | Stdio-only servers do not expose HTTP endpoints. |
| Bearer tokens in `Authorization` header (HTTP) | MCP Spec: Auth | 7.1 | N/A | Stdio-only servers do not expose HTTP endpoints. |
| Tokens MUST NOT appear in URL query strings | MCP Spec: Auth | 7.1 | N/A | Stdio-only servers do not expose HTTP endpoints. |
| No token passthrough (server uses own credentials) | MCP Spec: Security | 7.4 | Compliant | Server authenticates to backend with its own API key. No client tokens forwarded. |
| Credentials from environment, not source code | MCP Spec: Security | 7.1, 7.5 | Compliant | `ENV.fetch("API_KEY")` pattern used throughout. |
| Credentials validated at startup | MCP Spec: Security | 7.2 | Compliant | Startup validation raises on missing or invalid credentials. |
| Dev credentials blocked in production | MCP Spec: Security | 7.2 | Compliant | Startup validation rejects API keys starting with `dev-` in production. |
| Credentials MUST NOT be logged | MCP Spec: Security | 7.1, 7.5 | Compliant | No credential logging observed. Minimal logging currently. |
| Credentials MUST NOT be in container images | MCP Spec: Security | 7.1 | Compliant | Credentials injected via environment variables at runtime. |
| Token audience validation (MUST) | MCP Spec: Auth | 7.6.1 | Not Implemented (stdio) | Required for HTTP transport servers. The server must verify that it is the intended recipient, usually by the `aud` claim. |
| Token passthrough prohibition (MUST NOT) | MCP Spec: Auth | 7.6.3 | Compliant | Thin adapters use own credentials to authenticate to backend. Client tokens are never forwarded. |
| Resource indicators RFC 8707 | MCP Spec: Auth | 7.6.2 | N/A | Required for HTTP transport with OAuth. Not applicable to stdio transport with API key auth. |
| Protected Resource Metadata RFC 9728 (MUST) | MCP Spec: Auth | 7.6.7 | N/A | Required for HTTP transport with OAuth. Not applicable to stdio transport with API key auth. |
| Consent for each client in an authorization proxy (MUST) | MCP Spec: Security | 7.6.4 | N/A | Required if server proxies authorization. This specification also applies it to Client ID Metadata Documents. |
| Exact `redirect_uri` match and `state` validation in an authorization proxy (MUST) | MCP Spec: Security | 7.6.4 | N/A | Required if server proxies authorization. |
| Accept a broader scope that includes the necessary one (MUST) | MCP Spec: Auth | 7.6.6 | N/A | Required for HTTP transport with OAuth, if scopes have a hierarchy. |
| Refresh token rotation for public clients (MUST) | MCP Spec: Auth | 7.6.8 | N/A | Applies if server runs its own authorization server. |
| Client ID Metadata Documents: validation and SSRF protection | MCP Spec: Auth | 7.6.8 | N/A | Applies if server runs its own authorization server or proxies authorization. MCP makes SSRF protection a SHOULD. |
| Do not adopt dynamic client registration (deprecated) | MCP Spec: Deprecated Features | 7.6.8 | N/A | Applies if server runs its own authorization server or proxies authorization. |

---

## Logging

| MCP Spec Requirement | Source | This Spec | Thin Adapter Status | Notes |
|----------------------|--------|-----------|---------------------|-------|
| Log tool invocations | MCP Spec: Security | 9 | Not Implemented | No structured logging of tool calls. See Gap 3. |
| Log messages MUST NOT contain credentials | MCP Spec: Security | 9 | Compliant | No credentials in logs. Logging is minimal, so the risk surface is small. |
| Log messages MUST NOT contain PII | MCP Spec: Security | 9 | Compliant | Minimal logging currently produces no PII. Structured logging (Gap 3) will need to maintain this. |
| Log security-relevant events | MCP Spec: Security | 9 | Partial | Startup validation errors are surfaced. Runtime errors returned to client but not systematically logged. |

---

## Security Best Practices

| MCP Spec Requirement | Source | This Spec | Thin Adapter Status | Notes |
|----------------------|--------|-----------|---------------------|-------|
| Implement sandboxing for server execution | MCP Spec: Security | 13.1 | Partial | Runs in Docker container. Container does not enforce non-root. See deployment hardening. |
| Apply principle of minimal permissions | MCP Spec: Security | 2.5 | Partial | Single API key with broad access. Target state: per-user identity passed to backend. See SPEC 7.4. |
| Validate inputs at every trust boundary | MCP Spec: Security | 3.1 | Implemented | Schema validation on all tools. Backend performs its own validation. |
| Sanitize error messages | MCP Spec: Security | 5.1, 5.5 | Implemented | Error handling strips paths, SQL, and internal details. Truncates to 500 characters. |
| Prevent SSRF via URL validation | MCP Spec: Security | 3.4, 8.1 | Implemented | URL validation module checks scheme, resolves IPs against blocklist, blocks metadata endpoints. |
| Prevent command injection | MCP Spec: Security | 2.3, 3.5 | Implemented | No shell execution in codebase. Thin adapter pattern eliminates the vector. |
| Prevent path traversal | MCP Spec: Security | 2.3, 3.5 | Implemented | No filesystem access in codebase. Thin adapter pattern eliminates the vector. |
| Prevent code injection | MCP Spec: Security | 2.3, 3.5 | Implemented | No `eval`, `instance_eval`, `send` on tool inputs. Parameterized API variables used exclusively. |
| Use parameterized queries (not string interpolation) | MCP Spec: Security | 3.5 | Implemented | All API queries use parameterized variables. No string interpolation into queries. |
| Pin dependencies and scan for vulnerabilities | MCP Spec: Security | 11.3 | Partial | Lock file committed (pinning). No automated vulnerability scanning in CI. See Gap 7. |
| Defend against ATPA (output-based injection) | MCP Spec: Security | 5.4 | Not Implemented | User-generated content flows back unsanitized. No prompt injection pattern scanning on outputs. See Gap 8. |
| Enforce TLS certificate verification | MCP Spec: Security | 8.3 | Implemented | Default SSL verification. Certificate verification not disabled anywhere in codebase. |

---

## Primitives (Resources, Prompts, Elicitation, Sampling)

| MCP Spec Requirement | Source | This Spec | Thin Adapter Status | Notes |
|----------------------|--------|-----------|---------------------|-------|
| Resource URI validation | MCP Spec: Resources | 16.1 | N/A | Required if server exposes resources. Validate scheme, syntax, and reject path traversal. |
| `ttlMs` and `cacheScope` on list, discover, and read results (MUST) | MCP Spec: Caching | 16.1 | Not assessed | Applies to servers that accept MCP 2026-07-28, including servers that expose only tools. |
| Do not use `cacheScope` alone as an access control (MUST NOT) | MCP Spec: Caching | 16.1 | Not assessed | Check permission on every request. |
| Send only the notification types that the client requested (MUST) | MCP Spec: Subscriptions | 16.1 | N/A | Required if server supports `subscriptions/listen`. |
| Prompt input validation | MCP Spec: Prompts | 16.2 | N/A | Required if server exposes prompts. Sanitize dynamic arguments and audit for injection patterns. |
| Elicitation: no sensitive data in form mode | MCP Spec: Elicitation | 16.3 | N/A | Required if server uses elicitation. Sensitive data collection must use URL mode, not form mode. |
| Elicitation: verify that the user who completes the flow is the user who started it | MCP Spec: Elicitation | 16.3 | N/A | Required if server uses URL mode. This specification adds its own checks for the return from a third party and for the sign-in. |
| Elicitation: no sensitive information in the URL, and no access from the URL alone | MCP Spec: Elicitation | 16.3 | N/A | Required if server uses URL mode. |
| Elicitation: bind each request to the client and user identity | MCP Spec: Elicitation | 16.3 | N/A | Required if server uses elicitation. |
| Do not adopt deprecated features (sampling, protocol logging) | MCP Spec: Deprecated Features | 9.4, 16.4 | Not assessed | MCP says that new implementations SHOULD NOT adopt them. |
| Sampling: human-in-the-loop | MCP Spec: Sampling | 16.4 | N/A | Deprecated in MCP 2026-07-28. Applies if server uses sampling. Sampling requests should have iteration limits and user oversight. |

---

## Status Legend

| Status | Meaning |
|--------|---------|
| **Compliant** | Requirement fully met. |
| **Implemented** | Functionally implemented; may benefit from hardening. |
| **Partial** | Some aspects addressed; gaps remain. See referenced gap analysis items. |
| **Not Implemented** | Requirement not yet addressed. Active gap. |
| **Not assessed** | Not checked against a thin adapter yet. |
| **N/A** | Requirement does not apply to the current architecture (e.g., HTTP-only requirements for a stdio server). |
