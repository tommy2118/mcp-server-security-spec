# Changelog

All notable changes to the MCP Server Security Specification.

This changelog is updated automatically by the [monthly spec update workflow](.github/workflows/weekly-spec-update.yml) and manually for version releases.

## [Unreleased]

### Added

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
- Added CoSAI / OASIS Workstream 4 MCP Security Taxonomy (approved January 8, 2026) as reference [22] in Appendix A, and added Asana tenant isolation and WordPress MCP privilege escalation incidents as real-world examples in THREAT_MODEL.md T10 (Confused Deputy) ([source](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/model-context-protocol-security.md))
- Added OWASP Top 10 for Agentic Applications 2026 as reference [19] in Appendix A ([source](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/))
- Added CVE-2025-53109 / CVE-2025-53110 "EscapeRoute" (Cymulate, July 2025) as a real-world example in THREAT_MODEL.md T6 (Path Traversal) and as reference [20] in Appendix A ([source](https://cymulate.com/blog/cve-2025-53109-53110-escaperoute-anthropic/))
- Added Smithery.ai MCP hosting registry supply chain attack (GitGuardian, 2025) as a real-world example in THREAT_MODEL.md T12 (Supply Chain) and as reference [21] in Appendix A ([source](https://blog.gitguardian.com/breaking-mcp-server-hosting/))
- Added Postmark rug pull (September 2025) as a real-world example in THREAT_MODEL.md T3 (Rug Pull Attacks) as the first confirmed malicious MCP server in production ([source](https://mcpmanager.ai/blog/mcp-rug-pull-attacks/))

### Changed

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
