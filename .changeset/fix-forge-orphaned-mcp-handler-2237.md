---
"secureflow": patch
---

Remove the unreachable `handleMcpRequest` JSON-RPC handler from the Forge app. `rovo:mcp` exposes the existing `action` keys and Atlassian manages the MCP protocol layer, so the hand-rolled server was dead code with tool names that disagreed with the manifest (#2237).
