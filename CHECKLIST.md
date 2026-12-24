# MCP Server Build Checklist

**Version:** 0.2.0
**Date:** 2026-12-23
**Companion to:** [SPEC.md](SPEC.md) -- MCP Server Security Specification

Copy this checklist into your project's issue tracker or planning document at the start of every new MCP server build.

---

## Phase 1: Before Writing Code

- [ ] Document the threat model (what backend does this server expose? which threats from T1-T16 apply?)
- [ ] Choose thin adapter or thick server (justify in writing if thick; see SPEC Section 2.1)
- [ ] Choose transport: stdio or HTTP (see SPEC Section 6)
- [ ] Define backend authentication mechanism (API key, OAuth, service account; see SPEC Section 7.2)
- [ ] Enumerate all tools with read / write / destructive classification, and mark the external-send tools (see SPEC Section 7.3)
- [ ] List the permitted destinations of each external-send tool, or leave the tool off (see SPEC Section 7.3)
- [ ] Document required backend permissions per tool (see SPEC Section 2.5)
- [ ] Identify all trust boundaries and the validation mechanism at each (see SPEC Section 1.3)
- [ ] Define what "done" looks like for security review

---

## Phase 2: For Each Tool

**Schema and Annotations**

- [ ] `input_schema` defined with `type` for every property (SPEC 3.1)
- [ ] `required` fields enumerated (SPEC 3.1)
- [ ] `additionalProperties: false` set (SPEC 3.1)
- [ ] No reference to a network address, and the validator opens none, unless the restricted mode is on (SPEC 3.1)
- [ ] The validator opens no local files from schemas that the server did not write (SPEC 3.1)
- [ ] No sensitive parameter uses `x-mcp-header` (SPEC 3.1)
- [ ] Schema depth, number of subschemas, and validation time limited (SPEC 3.1)
- [ ] `maxLength` on every string parameter (SPEC 3.1, 3.3)
- [ ] `maxItems` on every array parameter (SPEC 3.3)
- [ ] `enum` used for parameters with known value sets (SPEC 3.1)
- [ ] Tool annotations set: `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` (SPEC 4.3)
- [ ] No tool parameter, such as `confirm`, counts as a confirmation, and no tool call counts as an approval (SPEC 7.3)
- [ ] For an external-send tool: destinations are checked before any DNS lookup or send, also if a parameter names them indirectly (SPEC 7.3)
- [ ] Write tools are idempotent, or their timeout errors state that the outcome is unknown and to check the current state (SPEC 4.3)

**Description**

- [ ] Description is a factual, concise statement of what the tool does and what it returns (SPEC 4.2)
- [ ] Description contains no LLM instructions ("always", "must", "important", "you should") (SPEC 4.2)
- [ ] Description does not reference other tools by name (SPEC 4.2)
- [ ] Description does not contain system-level instructions or prompt fragments (SPEC 4.2)

**Validation**

- [ ] The server validates the arguments of each call itself (SPEC 3.2)
- [ ] The backend validates the meaning of each parameter, or the server does if it acts without a backend. Exceptions are documented (SPEC 2.1, 3.2)
- [ ] Shell metacharacters rejected where parameters could reach shell execution (SPEC 3.2)
- [ ] Path traversal sequences rejected where parameters could become file paths (SPEC 3.2)
- [ ] No tool input interpolated into SQL, shell commands, code evaluation, or GraphQL strings (SPEC 3.5)
- [ ] If tool accepts URLs: SSRF validation applied (scheme, resolved IP, private ranges, metadata endpoints, post-redirect; SPEC 3.4, 8.1)

**Output**

- [ ] Output sanitized: no internal details, no credentials, no stack traces (SPEC 5.1, 5.2)
- [ ] Output size bounded (recommended: 100 KB max; SPEC 5.3)
- [ ] Large result sets paginated, not returned in full (SPEC 5.3)
- [ ] Truncated responses include a truncation indicator (SPEC 5.3)
- [ ] HTML tags stripped from output (SPEC 5.2)
- [ ] Error messages sanitized: no file paths, no SQL, no exception class names (SPEC 5.1)
- [ ] Error messages truncated to 500 characters maximum (SPEC 5.1)
- [ ] Business logic failures return `isError: true`, not JSON-RPC error codes (SPEC 5.5)
- [ ] Tool arguments that fail validation return `isError: true`, not `-32602` (SPEC 5.5)

---

## Phase 3: Server-Wide

**Rate Limiting**

- [ ] Per-tool rate limits implemented (recommended: 60 calls/minute/tool; SPEC 4.6)
- [ ] Global rate limit implemented as safety backstop (recommended: 300 calls/minute; SPEC 4.6)
- [ ] Rate limit error messages explicitly discourage LLM retry behavior (SPEC 4.6)
- [ ] Each paid service that a tool uses has a hard spending limit and an alert below it. If the service has no hard limit, the server counts the cost and refuses calls above a limit (SPEC 4.6)

**Logging**

- [ ] Structured logging for tool invocations (tool name, parameters, duration, outcome) (SPEC 9)
- [ ] Structured logging for authentication events (SPEC 9)
- [ ] Denied tool calls logged with the status `denied` and a request ID (SPEC 9.1)
- [ ] Structured logging for errors (SPEC 9)
- [ ] No credentials in logs at any level, including partial values (SPEC 7.1, 9)
- [ ] Tool inputs sanitized before inclusion in log messages (SPEC 3.5)
- [ ] All diagnostic output to stderr, never stdout (stdio transport; SPEC 6.1)

**Credential Management**

- [ ] Credentials stored in environment variables or a secrets manager, not in source code (SPEC 7.1, 7.5)
- [ ] Credentials validated at startup; server refuses to start if missing (SPEC 7.2)
- [ ] Development credentials blocked in production (SPEC 7.2)
- [ ] HTTPS required for all backend calls in production (SPEC 8.3)
- [ ] Different credentials used per environment (dev/staging/prod; SPEC 7.5)

**Architecture**

- [ ] Fail-closed defaults: missing config = refuse to start (SPEC 7.2)
- [ ] No shell execution, no eval, no direct DB access (unless server's explicit purpose; SPEC 2.3)
- [ ] Single outbound integration mechanism, or multiple paths independently validated and audited (SPEC 2.3)
- [ ] All tools are stateless: class methods or pure functions, no mutable instance state (SPEC 2.2)
- [ ] No credentials, sessions, or authorization decisions cached in server memory, except the server's own backend credential for a documented short interval, or its access token until it expires (SPEC 2.2)
- [ ] State encoded in opaque tokens is integrity-protected, unless a changed token can only cause a failed request or return data that the caller can already request (SPEC 2.2)
- [ ] `requestState` that affects authorization, resource access, or business logic is integrity-protected and bound to the user, a short expiry, and the original request, and the server checks all three on each retry (SPEC 2.2)
- [ ] A retry with no `requestState` does not continue an operation, and each retry checks permission again (SPEC 2.2)
- [ ] State that can be used only once is checked and recorded in one atomic step, and a second use is rejected (SPEC 2.2)
- [ ] Each state handle is bound to its user, or is shared on purpose and the user's permission is checked on each use. No handle is accepted as proof of identity (SPEC 2.2)

**SSRF Protection (if any tool accepts URLs)**

- [ ] URL scheme validated (HTTPS required by default; SPEC 3.4)
- [ ] Resolved IP checked against the blocked ranges (SPEC 3.4, 8.1)
- [ ] Cloud metadata endpoints blocked (169.254.169.254, metadata.google.internal; SPEC 3.4)
- [ ] Localhost variants blocked (SPEC 3.4)
- [ ] IP re-validated after following redirects (SPEC 8.1)
- [ ] Redirect following limited (recommended: max 3; SPEC 8.1)

**Dependencies**

- [ ] Lock file committed (Gemfile.lock, package-lock.json, etc.; SPEC 11.3)
- [ ] Dependency vulnerability scanning configured (bundle audit, npm audit, etc.; SPEC 11.3)
- [ ] Static analysis of the server's own code configured and tested with unsafe sample code (SPEC 12.1)
- [ ] Transport isolation: one transport per server process (SPEC 6.3)

---

## Authorization Hardening (HTTP Transport)

- [ ] Every endpoint and method that receives or sends MCP messages requires authentication (7.1)
- [ ] No earlier request or session ID establishes identity or permissions (6.2)
- [ ] A request that uses MCP 2026-07-28 is rejected when a required header is missing, repeated, or different from the body (6.2)
- [ ] A gateway that makes a security decision denies by default, and permits only values that it finds and recognizes (6.2)
- [ ] A gateway that authorizes from `Mcp-Method` or `Mcp-Name` rejects each request that does not name MCP 2026-07-28 in both the header and the body (6.2)
- [ ] A gateway reads tool parameters from the body, and rejects duplicate keys and keys that differ only in letter case from another key or from an expected key, before it makes a security decision (6.2)
- [ ] The accepted protocol versions are an explicit decision, and no operation runs in any other version (6.2)
- [ ] If a gateway enforces the minimum version or makes another security decision, clients cannot reach the server without it (6.2)
- [ ] Rate limits, permissions, and audit entries do not use `clientInfo` as the client's identity (4.6, 7.3, 9.3)
- [ ] If the server accepts a protocol version earlier than MCP 2026-07-28, it meets SPEC.md Appendix B
- [ ] IP allowlist (if supported): an empty or missing list denies all requests, and only an explicit setting turns the feature off (7.1)
- [ ] Routing data is kept separate, so that concurrent clients never receive each other's messages (6.2)
- [ ] The server verifies that each token was issued for it, usually by the `aud` claim (7.6.1)
- [ ] Resource indicators (RFC 8707) are included in token requests (7.6.2)
- [ ] Client tokens are never forwarded to backend APIs (7.6.3)
- [ ] Proxy servers implement per-client consent registry (7.6.4)
- [ ] Consent cookies use __Host- prefix with Secure/HttpOnly/SameSite=Lax (7.6.4)
- [ ] Proxy servers bind each approval to the client, `redirect_uri`, and scopes on the page (7.6.4)
- [ ] Proxy servers match each `redirect_uri` exactly, except for the port of a loopback address, and accept a third party's return only from the same browser (7.6.4)
- [ ] Third-party credentials do not transit through the MCP client (7.6.5)
- [ ] User identity is verified for third-party auth flows (7.6.5)
- [ ] A server that uses more than one third-party authorization server prevents mix-up attacks (7.6.5)
- [ ] Protected Resource Metadata (RFC 9728) is published and clients can find it, if the server uses OAuth (7.6.7)
- [ ] New servers do not use dynamic client registration, which is deprecated, unless there is a documented reason (7.6.8)
- [ ] The consent page shows the host of the `redirect_uri`, and redirect URIs use HTTPS, `localhost`, or a loopback address (7.6.8)
- [ ] Requests for client metadata documents meet the SSRF rules, client details are untrusted input, redirects are not followed, logos come from a trusted server, a document that is not valid or that has a shared secret stops the authorization, and the user is then not sent to the client (7.6.8)

---

## Resources, Prompts, and Elicitation

- [ ] Resource URIs are validated (scheme, syntax, path traversal) (16.1)
- [ ] File-scheme resources validate paths against configured roots (16.1)
- [ ] Subscriptions check permission at the start and before each notification, and end when the credential expires (16.1)
- [ ] Subscriptions for each caller and URIs in each subscription are limited (16.1)
- [ ] Results that depend on the caller, including filtered tool lists, have `cacheScope: "private"` (16.1)
- [ ] `ttlMs` is short enough for a permission change (16.1)
- [ ] Resource content from external sources has provenance labeling (16.1)
- [ ] Prompt definitions follow description hygiene rules (16.2)
- [ ] Dynamic prompt arguments are sanitized (16.2)
- [ ] Sensitive data collection uses URL mode, not form mode (16.3)
- [ ] The person who opens an elicitation URL, and the browser that comes back from a third party, are verified (16.3)
- [ ] The user is verified again before the server stores anything (16.3)
- [ ] An authorization code from a rejected return is never accepted later (16.3)
- [ ] A server with one local user follows the separate rules in 16.3 in place of the user and browser checks (16.3)
- [ ] Elicitation URLs contain no sensitive information and give no access by themselves (16.3)
- [ ] An `accept` answer is not used as permission, or as proof that a URL mode interaction is complete (16.3)
- [ ] New servers do not use sampling or MCP protocol logging, which are deprecated (9.4, 16.4)
- [ ] Sampling requests have iteration limits (16.4)

---

## Server Profile

- [ ] Server profile is identified (thin adapter / HTTP proxy / stateful auth / filesystem-CLI) (15.1-15.4)
- [ ] Profile-specific requirements from Section 15.5 matrix are applied
- [ ] Filesystem/CLI servers run in a sandbox (MUST) (15.4)
- [ ] Filesystem/CLI servers keep tool parameters from being read as command options (MUST) (15.4)
- [ ] Stateful auth servers encrypt tokens at rest (15.3)

---

## Phase 4: Before Deployment

**Security Testing**

- [ ] Injection tests pass (SQL, shell, path traversal, GraphQL, log injection; SPEC 3.5)
- [ ] SSRF tests pass (private IPs, metadata endpoints, DNS rebinding via redirect; SPEC 3.4, 8.1)
- [ ] Authentication bypass tests pass (missing credentials, invalid tokens; SPEC 7.1)
- [ ] Tool authorization tests pass (a denied call returns an error, does not run, and is logged; SPEC 7.3, 12.1)
- [ ] External send tests pass (nothing arrives at an unlisted destination without a person's approval for that exact call; SPEC 7.3, 12.4)
- [ ] Repeated write tests pass (for tools annotated `idempotentHint: true`, a write sent twice changes state once; SPEC 4.3, 12.1)
- [ ] Rate limit tests pass (per-tool, global, error message content; SPEC 4.6)
- [ ] Output sanitization tests pass (error messages, large responses, credential stripping; SPEC 5)

**Tool Descriptions**

- [ ] All tool descriptions audited for poisoning patterns (SPEC 4.2)
- [ ] Automated scan for flagged patterns: "you must", "always", "never", "ignore previous", "system:", "important:" (SPEC 4.2)

**Container and Infrastructure**

- [ ] Container runs as non-root with minimal permissions (SPEC 2.5)
- [ ] Network access restricted to required backends only (SPEC 8.2)
- [ ] Resource limits configured (memory, CPU)
- [ ] TLS certificate verification enabled on all outbound connections (SPEC 8.3)
- [ ] TLS 1.2 minimum enforced; TLS 1.0 and 1.1 rejected (SPEC 8.3)

**Operations**

- [ ] Monitoring and alerting configured
- [ ] Incident response procedure documented
- [ ] Key rotation procedure documented and tested, with no code change or image rebuild (SPEC 14.2)
- [ ] Dependency vulnerability scan is clean (SPEC 11.3)
- [ ] Backend enforces its own authorization independently of the MCP server (SPEC 2.4, Layer 4)
