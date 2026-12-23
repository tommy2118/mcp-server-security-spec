# Changelog

All notable changes to the MCP Server Security Specification.

This changelog is updated automatically by the [monthly spec update workflow](.github/workflows/weekly-spec-update.yml) and manually for version releases.

## [Unreleased]

### Added

- Added RSpec examples that run the samples in SPEC.md 8.1, 9.2, and 15.4, and the mitigations in THREAT_MODEL.md sections 6 and 7, from the documents' own text
- Added CoSAI / OASIS Workstream 4 MCP Security Taxonomy (approved January 8, 2026) as reference [22] in Appendix A, and added Asana tenant isolation and WordPress MCP privilege escalation incidents as real-world examples in THREAT_MODEL.md T10 (Confused Deputy) ([source](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/model-context-protocol-security.md))
- Added OWASP Top 10 for Agentic Applications 2026 as reference [19] in Appendix A ([source](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/))
- Added CVE-2025-53109 / CVE-2025-53110 "EscapeRoute" (Cymulate, July 2025) as a real-world example in THREAT_MODEL.md T6 (Path Traversal) and as reference [20] in Appendix A ([source](https://cymulate.com/blog/cve-2025-53109-53110-escaperoute-anthropic/))
- Added Smithery.ai MCP hosting registry supply chain attack (GitGuardian, 2025) as a real-world example in THREAT_MODEL.md T12 (Supply Chain) and as reference [21] in Appendix A ([source](https://blog.gitguardian.com/breaking-mcp-server-hosting/))
- Added Postmark rug pull (September 2025) as a real-world example in THREAT_MODEL.md T3 (Rug Pull Attacks) as the first confirmed malicious MCP server in production ([source](https://mcpmanager.ai/blog/mcp-rug-pull-attacks/))

### Changed

- Fixed the URL validation sample in SPEC.md 8.1. It accepted IPv6 loopback, IPv4-mapped metadata addresses, and any host that did not resolve. It now accepts only `https`, as Section 3.4 requires by default
- Added `100.100.100.200/32` to the blocked ranges in SPEC.md 8.1, to match the metadata endpoints in Section 3.4
- Added `::/128` to the blocked ranges in SPEC.md 8.1. It is the IPv6 form of `0.0.0.0` and can reach loopback
- Fixed the log sanitization sample in SPEC.md 9.2. It replaced ordinary values with `nil` and did not redact by key name. It now also redacts credentials inside nested hashes and lists
- Fixed the path validation sample in SPEC.md 15.4. It accepted a sibling directory that shares the root's name prefix, and a symlink to an outside file that does not exist yet
- Fixed the command execution sample in SPEC.md 15.4. It raised `NameError` on every call. It now runs in `allowed_root`, refuses options and outside paths, and no longer permits `git` and `find`, whose arguments can run other commands
- Fixed the path traversal mitigation in THREAT_MODEL.md T6. It accepted a sibling directory that shares the base directory's name prefix. The mitigation table now names this case
- Fixed the command injection mitigation in THREAT_MODEL.md section 7. `grep` read a pattern that starts with `-` as an option, so a caller could name a file to read patterns from. Removed the backtick option, which the mitigation table forbids, and added option handling to the table
- Corrected the SPEC.md references in the THREAT_MODEL.md section 7 mitigation table from Section 3.6, which does not exist, to Section 3.5

### Removed
