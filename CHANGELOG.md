# Changelog

All notable changes to the MCP Server Security Specification.

This changelog is updated automatically by the [monthly spec update workflow](.github/workflows/weekly-spec-update.yml) and manually for version releases.

## [Unreleased]

### Added

- Added rules to SPEC.md 7.6.8 for client metadata documents: no shared secrets [47], no return to the client after a document fails [59], and logos from a trusted server [59]. Test 24 covers them
- Added a rule to SPEC.md 4.6 to set a spending limit at each paid service, because rate limits do not count cost
- Added a rule to SPEC.md 12.1 to scan the server's own code for shell calls and dynamic evaluation
- Added the OWASP MCP Top 10 mapping for T13 to T16 to THREAT_MODEL.md. The mapping is this document's own reading [16]
- Added T13 to T16 to the threat catalog in SPEC.md 1.2, which stopped at T12. THREAT_MODEL.md already described them
- Added IP ranges to SPEC.md 8.1 and its sample: IPv4 ranges that are not public [55], IPv4 multicast, all IPv6 addresses outside `2000::/3`, four IPv6 ranges inside it [56], and an Azure platform address [57]. The old sample accepted, for example, the metadata address inside a NAT64 address
- Added a rule to SPEC.md 14.2: a credential that the server reads after startup passes the startup checks before use
- Added rules for external-send tools to SPEC.md 7.3 (T2). The server checks each destination against the operator's list, and sends elsewhere only with a person's approval for that exact call. Without a list, the tool is off by default. The check comes before any DNS lookup, because a host name can carry data
- Added rules for an approval by a person to SPEC.md 7.3. The new reference [58] shows a confirmation dialog that hid stolen data
- Added audit entries for external sends to SPEC.md 9.5, and manual security test 28 to SPEC.md 12.4
- Added specs for the backend connection and startup validation samples. Faraday is now a development dependency

### Changed

- Changed SPEC.md 7.6.8: an authorization server MUST NOT follow a redirect to a client metadata document. This was a SHOULD NOT. A later version of the draft makes the same change [59]
- Corrected a claim in THREAT_MODEL.md T3 and T14 that the stdio transport stops tool definitions from changing. The transport does not control this
- Resolved a contradiction between SPEC.md 2.1, which forbade validation beyond the input schema, and 3.2, which required it. A new table in 2.1 names the owner of each check. The server protects itself and its own actions, and the backend decides what is valid and what a user can access. A server without a backend owns every check
- Added rules to SPEC.md 3.2: the server returns a backend refusal as a tool execution error, and does not report success or try the operation in a different way. If the backend cannot make a necessary check, the server makes it or does not offer the operation
- Changed two T10 mitigations in THREAT_MODEL.md that told the server to decide which data a user can access. SPEC.md 7.4 gives that decision to the backend
- Corrected the SPEC.md section numbers in the THREAT_MODEL.md mitigation tables. Mitigations that no section requires now say so
- Resolved a contradiction between the rotation rules in SPEC.md 7.2, 7.5, 14.1, and 14.2. An operator can replace a credential without a code change or an image rebuild, and a rolling restart is acceptable. Section 14.2 has the full rule. This is now a MUST in 7.5, which said SHOULD. Sections 2.2, 2.3, 7.1, 10.1, and 15.1 now permit what Sections 7.2 and 7.5 already permitted
- Changed the backend connection sample in SPEC.md 7.2 to set the key on each request. The old sample kept the key until a restart. A request that the backend refuses now raises an error, and the error does not contain the key
- Changed the startup validation sample in SPEC.md 7.2 to refuse a key that contains a control character. An HTTP library can show such a key in its error
- Changed SPEC.md 7.3: a tool parameter no longer counts as a confirmation, also for destructive tools, because the model can fill it in
- Changed SPEC.md 8.2: an approval by a person can replace the hostname allowlist check for one URL. It does not replace the address checks in 8.1
- Changed SPEC.md 2.2 to permit a record of an approval, if the backend cannot keep it
- Changed SPEC.md 4.3: `openWorldHint` is `true` for each external-send tool. Changed SPEC.md 9.1: `denied` also covers a missing approval
- Corrected a row in COMPLIANCE_MATRIX.md. MCP says that clients SHOULD prompt for confirmation, and the row said that tools MUST
- Changed SPEC.md 16.3: an elicitation answer can be an approval only if the operator has verified the clients
- Changed SPEC.md 3.4 to point to the ranges in 8.1. The two lists were different
- Changed the path sample in THREAT_MODEL.md T6 to refuse a path that is not a readable file. The old sample returned the server's full path in an error
- Changed the rate limit in THREAT_MODEL.md T9 from 10 to 60 calls per minute, to match SPEC.md 4.6

### Removed

- Removed references from COMPLIANCE_MATRIX.md to numbered gaps that no document defines

## [0.2.0] - 2026-12-23

This version moves the baseline from MCP 2025-11-25 to MCP 2026-07-28.

### Added

- Added subscription rules to SPEC.md 16.1 for `subscriptions/listen`: check permission before each notification, end the stream when the credential expires, and limit the number of subscriptions. MCP gives no authorization rules for subscriptions, so most of these are this specification's own ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions))
- Added cache hint rules to SPEC.md 16.1. A result that depends on the caller must be `private`, and `cacheScope` is not an access control. The rule that a public result is safe to show to anyone is stricter than MCP ([source](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching))
- Added schema rules to SPEC.md 3.1: JSON Schema 2020-12 is the default, the server does not open network references, and validation has limits. MCP makes the limits a SHOULD. The rules for `$dynamicRef` and local files are this specification's own ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#json-schema-usage))
- Added MCP's advice against `x-mcp-header` on sensitive parameters to SPEC.md 3.1 ([source](https://modelcontextprotocol.io/specification/2026-07-28/server/tools))
- Added tests 25 to 27 to SPEC.md 12.4, rows for cache hints and subscriptions to the profile table in 15.5, a rule for `resources/subscribe` to Appendix B, a shared cache failure to THREAT_MODEL.md T11, references [51] to [54], and the matching checklist and COMPLIANCE_MATRIX.md lines
- Added SPEC.md 7.6.8 on client registration: rules for Client ID Metadata Documents, redirect URIs, and untrusted client details. It marks dynamic client registration as deprecated ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration))
- Added two proxy rules from MCP to SPEC.md 7.6.4: match the `redirect_uri` exactly, and accept a return only from the same browser. Added this specification's own rules to bind each approval to the page that the user saw, and to ask for consent again if the client changes ([source](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices))
- Added issuer checks to SPEC.md 7.6.2 and 7.6.5, and rules for scope errors, scope hierarchies, and `offline_access` to 7.6.6. A missing scope gets `403`, which MCP makes a SHOULD ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization))
- Added tests 23 and 24 to SPEC.md 12.4, references [46] to [50], new variants to THREAT_MODEL.md T5 and T10, and the matching checklist and COMPLIANCE_MATRIX.md items
- Added URL mode elicitation rules to SPEC.md 16.3: verify the person who opens the URL and the browser that comes back from a third party, put no sensitive information in the URL, and do not treat an `accept` answer as permission or as proof of completion. MCP requires that the same user starts and completes the flow, and this specification adds the checks after the URL is opened ([source](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation))
- Added more elicitation rules to SPEC.md 16.3: bind each question to the client, do not ask for sensitive information in form mode when the client has no URL mode, do not put links in forms, require HTTPS (MCP says SHOULD), do not use URL mode to authorize the user for the MCP server, do not use the OAuth device flow, do not accept an authorization code from a rejected return, and do not use URL mode for credentials if the server cannot identify the person. A server on the user's own computer has an exception
- Added a known limit to SPEC.md 16.3: a server cannot refuse a code that it does not see. The text recommends pushed authorization requests (RFC 9126) with PKCE ([source](https://www.rfc-editor.org/rfc/rfc9126))
- Added rules to SPEC.md 16.4 for a server that calls an LLM provider directly instead of using sampling
- Added test 22 to SPEC.md 12.4, a second form of the attack to THREAT_MODEL.md T16, references [41] to [45], and the matching checklist and COMPLIANCE_MATRIX.md items
- Added rules for `requestState` to SPEC.md 2.2: bind it to the user, a short expiry, and the original request, do not continue without it, and check permission on each retry. MCP recommends the binding, and this specification requires it ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr))
- Added a Ruby sample that signs and verifies `requestState` to SPEC.md 2.2, with RSpec examples that run it from the document's own text
- Added a rule to SPEC.md 2.2 that the server enforces single use, and an exception that lets it record that use
- Added rules for state handles to SPEC.md 2.2 and 15.3. MCP recommends that a handle is bound to its user, and this specification requires it ([source](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices))
- Added tests 20 and 21 to SPEC.md 12.4, state handles and `requestState` to THREAT_MODEL.md T11, and the matching checklist and COMPLIANCE_MATRIX.md items
- Added request validation to SPEC.md 6.2: the server rejects an MCP 2026-07-28 request when a required header is missing, repeated, or different from the body. A gateway that authorizes from the headers must deny by default, must also read the version from the body, and must reject duplicate keys ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http))
- Added a minimum protocol version to SPEC.md 6.2. The operator chooses the accepted versions, and the check reads both the header and the body. Appendix B.1 has the matching rules for `initialize` and existing sessions. MCP does not require a minimum version ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning))
- Added rules that `clientInfo` is not an identity for rate limits, permissions, or audit entries, in SPEC.md 4.6, 7.3, and 9.3. MCP says SHOULD NOT, and this specification says MUST NOT ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic))
- Added tests 16 to 19 to SPEC.md 12.4, test 5 to Appendix B.3, a header mismatch variant to THREAT_MODEL.md T10, and references [39] and [40]
- Added Appendix B to SPEC.md for servers that accept protocol versions earlier than MCP 2026-07-28. It holds the session requirements that were in 6.2, and adds: authenticate every request in a session, bind each session to its user, and never put a session ID in a URL. MCP recommends the binding, and this specification requires it ([source](https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices))
- Added the MCP 2026-07-28 specification, authorization, and security best practices pages as references [36], [37], and [38]
- Added client isolation requirements to SPEC.md 6.2, and CVE-2026-25536 as reference [23] and as an example in THREAT_MODEL.md T11 ([source](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-345p-7cg4-v4c7))
- Added requirements to SPEC.md 7.1 for authentication on every MCP endpoint and method and for empty or missing IP allowlists, and CVE-2026-33032 as reference [26] and as an example in THREAT_MODEL.md T11 ([source](https://github.com/0xJacky/nginx-ui/security/advisories/GHSA-h6c2-x2m2-mwhf))
- Added figures on authentication in remote MCP servers to SPEC.md 7.1, with reference [27] ([source](https://arxiv.org/abs/2605.22333))
- Added CVE-2025-68143, CVE-2025-68144, and CVE-2025-68145 in `mcp-server-git` as reference [24] and as examples in THREAT_MODEL.md T6 and T7 ([source](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5cgr-j3jf-jw3v))
- Added CVE-2025-53967 in Framelink Figma MCP Server as reference [25] and as an example in THREAT_MODEL.md T7 ([source](https://github.com/advisories/GHSA-gxw4-4fc5-9gr5))
- Added the matching items to the SPEC.md section checklists and CHECKLIST.md
- Added tests for missing authentication and client isolation to SPEC.md 12.4
- Added mitigations for client isolation, endpoint authentication, and empty IP allowlists to THREAT_MODEL.md T11
- Added argument injection to the scope of T7, and missing authentication and data sent to the wrong client to the scope of T11, in SPEC.md 1.2 and THREAT_MODEL.md, with the matching CWEs
- Added a study of MCP registries as reference [28] and as an example in THREAT_MODEL.md T12 ([source](https://arxiv.org/abs/2510.16558))
- Added RSpec examples that run the samples in SPEC.md 8.1, 9.2, and 15.4, and the mitigations in THREAT_MODEL.md sections 6 and 7, from the documents' own text
- Added requirements to SPEC.md 7.3: check tool restrictions on every `tools/call` request, stop a denied call before its operation starts, and log it
- Added the `denied` result status to SPEC.md 9.1, and the request ID to the authorization failure event
- Added requirements to SPEC.md 4.3 for repeated calls to tools that change backend state
- Added a requirement to SPEC.md 15.4: a tool parameter must not be read as a command option unless the option is allowlisted
- Added the `denied` audit outcome to SPEC.md 9.5
- Added the matching items to CHECKLIST.md
- Added tool authorization and repeated write tests to SPEC.md 12.1 and 12.5, and a tool authorization bypass item to 12.4
- Added SPEC.md 7.6.7, which requires servers that use OAuth over HTTP to publish Protected Resource Metadata, a test for it in 12.5, and RFC 9728 as reference [34]. The MCP specification already required this in version 2025-11-25 ([source](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization))
- Added a requirement to SPEC.md 2.2: protect the integrity of state that the server encodes in opaque tokens, and reject a token that fails verification. This is this specification's own rule. MCP 2026-07-28 has a similar rule for `requestState`, and is reference [35] ([source](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr))
- Added the matching items to the SPEC.md section checklists, CHECKLIST.md, and COMPLIANCE_MATRIX.md
- Added CoSAI / OASIS Workstream 4 MCP Security Taxonomy (approved January 8, 2026) as reference [22] in Appendix A, and added Asana tenant isolation and WordPress MCP privilege escalation incidents as real-world examples in THREAT_MODEL.md T10 (Confused Deputy) ([source](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/whitepapers/model-context-protocol-security.md))
- Added OWASP Top 10 for Agentic Applications 2026 as reference [19] in Appendix A ([source](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/))
- Added CVE-2025-53109 / CVE-2025-53110 "EscapeRoute" (Cymulate, July 2025) as a real-world example in THREAT_MODEL.md T6 (Path Traversal) and as reference [20] in Appendix A ([source](https://cymulate.com/blog/cve-2025-53109-53110-escaperoute-anthropic/))
- Added Smithery.ai MCP hosting registry supply chain attack (GitGuardian, 2025) as a real-world example in THREAT_MODEL.md T12 (Supply Chain) and as reference [21] in Appendix A ([source](https://blog.gitguardian.com/breaking-mcp-server-hosting/))
- Added Postmark rug pull (September 2025) as a real-world example in THREAT_MODEL.md T3 (Rug Pull Attacks) ([source](https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html), [background on rug pulls](https://mcpmanager.ai/blog/mcp-rug-pull-attacks/))

### Changed

- Changed the document version from 0.1.0 to 0.2.0
- Replaced `resources/subscribe` with `subscriptions/listen` in SPEC.md 16.1, because MCP 2026-07-28 replaced it
- Added MCP's advice on the `https://` resource scheme to SPEC.md 16.1
- Corrected the consent-cookie attack in SPEC.md 7.6.4. It mixed the third party's code with the MCP code. It also applies to Client ID Metadata Documents, not only to dynamic client registration
- Corrected SPEC.md 7.6.1, which accepted only the `aud` claim and disagreed with 7.6.2
- Marked protocol logging (SPEC.md 9.4) and sampling (16.4) as deprecated. The requirements stay for servers that still use them ([source](https://modelcontextprotocol.io/specification/2026-07-28/deprecated))
- Corrected the elicitation phishing defenses in SPEC.md 16.3 and THREAT_MODEL.md T16. A random token in the URL does not prevent the attack, because the attacker sends the whole URL
- Changed the `includeContext` advice in SPEC.md 16.4 to omit it or use `none`, because MCP deprecates the other values. `allServers` is now a MUST NOT
- Changed the elicitation text in SPEC.md 16.3 from sessions to users, and made form validation a MUST. MCP says SHOULD
- Corrected the expiration of elicitation URLs in THREAT_MODEL.md T16 to 10 minutes, to match SPEC.md 16.3
- Corrected the SPEC.md Section 12 checklist, which gave an old number of penetration tests
- Changed the log and audit examples in SPEC.md 9.3 and 9.5. The `client_id` value was a client name that the client reports itself. For stdio servers, SPEC.md 9.1 now uses a configured identity or the operating system user, not the host application name
- Changed the protocol baseline from MCP 2025-11-25 to MCP 2026-07-28, which has no protocol sessions. SPEC.md 6.2 no longer requires session IDs, and 12.4, 15.2, THREAT_MODEL.md T11, CHECKLIST.md, and COMPLIANCE_MATRIX.md match it ([source](https://modelcontextprotocol.io/specification/2026-07-28/changelog))
- Replaced the test that used a session from different IP addresses with a test that uses it as a different user, because Appendix B binds a session to its user. Added a test for ended sessions
- Corrected SPEC.md 9.4 and 16.3 for MCP 2026-07-28: the client must ask for log messages, and elicitation permits arrays for multi-select enums ([logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging), [elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation))
- Corrected the citation for the quotation in About This Document
- Corrected two session rules while moving them to Appendix B. The server returns the session ID in the `initialize` response, not in every response. An ended session gets `404`, not `400`, and this specification applies the same code to an unknown session ([source](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports))
- Rechecked the older statistics and incidents against their sources, and corrected the ones that did not match
- Corrected the OAuth metadata discovery description and scenario in THREAT_MODEL.md T5: discovery starts from the MCP server's Protected Resource Metadata ([source](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization))
- Corrected SPEC.md 5.5: input validation errors are tool results with `isError: true`, not `-32602` protocol errors. Matched the tests in SPEC.md 12.3 and 12.5, and added a COMPLIANCE_MATRIX.md line ([source](https://modelcontextprotocol.io/specification/2025-11-25/server/tools))
- Credited the 43% command injection and 30% SSRF figures to Equixly, as reference [29], instead of Endor Labs. Changed the 82% path traversal figure from "susceptible" to "use file operations that are prone to path traversal" ([Equixly](https://equixly.com/blog/2025/03/29/mcp-server-new-security-nightmare/), [Endor Labs](https://www.endorlabs.com/learn/classic-vulnerabilities-meet-ai-infrastructure-why-mcp-needs-appsec))
- Replaced the 142.4x token amplification figure, which was credited to MCPTox, with 4.3x to 20.3x from the revised version of the paper it came from, as reference [30] ([source](https://arxiv.org/abs/2602.14798))
- Corrected the MCPTox results in THREAT_MODEL.md T1 and the paper's title in reference [7] ([source](https://arxiv.org/abs/2508.14925))
- Replaced the OWASP MCP labels in THREAT_MODEL.md with the categories that OWASP published. SSRF and denial of wallet have no direct category, and threats 13 to 16 are not mapped yet ([source](https://owasp.org/www-project-mcp-top-10/))
- Described the Supabase/Cursor case as a research demonstration, and replaced the dead link in reference [15] ([source](https://generalanalysis.com/blog/supabase-mcp-blog))
- Corrected the Invariant Labs, WhatsApp, Asana, WordPress, Capital One, event-stream, and ua-parser-js examples in THREAT_MODEL.md
- Corrected reference [10] to the title and subject of the Unit 42 page, and replaced the two claims that the page does not support
- Corrected the CVSS score of CVE-2025-53109 to 7.3, and kept Cymulate's 8.4 as its own score ([source](https://nvd.nist.gov/vuln/detail/CVE-2025-53109))
- Corrected the `mcp-remote` download figure: it is the total at disclosure, not the number affected
- Updated the links in references [1] and [22], and the threat count and contributors in [22]
- Credited the DREAD scores in SPEC.md 1.2 to reference [18] only, because [7] has no DREAD scores, and stated that only T1 and T2 are scored
- Qualified the claim about more capable models in SPEC.md T1, added Equixly's 22% path traversal figure to T6, and matched the T8 wording to Endor Labs
- Added Unit 42's sampling research as an example in THREAT_MODEL.md T9, and noted in reference [9] that its link now redirects
- Added sources for the figures in README.md, with references [29] and [31], and for the Postmark and Capital One figures, as references [32] and [33]
- Corrected CVE-2026-21852: it is a Claude Code flaw, not an mcp-remote flaw. Updated references [13] and [14] and the examples in THREAT_MODEL.md T2, T7, and T12 ([source](https://github.com/advisories/GHSA-jh7p-qr78-84p7))
- Corrected the cause of CVE-2025-6514 in THREAT_MODEL.md T7, removed it as an SSRF example from T5, and changed "weekly downloads" to "downloads" in T12 ([cause](https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/), [download figure](https://thehackernews.com/2025/07/critical-mcp-remote-vulnerability.html))
- Fixed the URL validation sample in SPEC.md 8.1. It accepted IPv6 loopback, IPv4-mapped metadata addresses, and any host that did not resolve. It now accepts only `https`, as Section 3.4 requires by default, and loads the libraries it uses
- Added `100.100.100.200/32` to the blocked ranges in SPEC.md 8.1, to match the metadata endpoints in Section 3.4
- Added `::/128` to the blocked ranges in SPEC.md 8.1. It is the IPv6 form of `0.0.0.0` and can reach loopback
- Fixed the log sanitization sample in SPEC.md 9.2. It replaced ordinary values with `nil` and did not redact by key name. It now also redacts credentials inside nested hashes and lists
- Fixed the path validation sample in SPEC.md 15.4. It accepted a sibling directory that shares the root's name prefix, and a symlink to an outside file that does not exist yet. It now resolves the root and starts relative paths from it. It no longer expands `~`
- Fixed the command execution sample in SPEC.md 15.4. It raised `NameError` on every call. It now loads `open3`, runs in `allowed_root`, refuses options and outside paths, and no longer permits `git` and `find`, whose arguments can run other commands
- Fixed the path traversal mitigation in THREAT_MODEL.md T6. It accepted a sibling directory that shares the base directory's name prefix. The mitigation table now names this case
- Changed the refusals in the path and command samples from `SecurityError` to `AccessDenied`, a `StandardError`, because a plain `rescue` does not catch `SecurityError`. A path that cannot be resolved is now refused without showing the server's path
- Fixed the command injection mitigation in THREAT_MODEL.md section 7. `grep` read a pattern that starts with `-` as an option, so a caller could name a file to read patterns from. Removed the backtick option, which the mitigation table forbids, and added option handling to the table
- Replaced the references to SPEC.md Sections 3.6 and 3.7, which do not exist, in the THREAT_MODEL.md section 7 and 8 mitigation tables
- Changed the `idempotentHint` definition in SPEC.md 4.3 from "produce the same result" to "no additional effect", to match the MCP specification

### Removed

- Removed figures with no source that could be confirmed: "30+ CVEs" in README.md, and in THREAT_MODEL.md the CyberArk 80% success rate, the `ua-parser-js` weekly downloads, and the number of CI pipelines in the Codecov attack
- Removed the `ua-parser-js` malware details from THREAT_MODEL.md, because the cited CISA alert does not state them. Users report such details in the cited GitHub issue

## [0.1.0] - 2026-03-29

Initial release.
