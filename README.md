# nim-mcp

Minimal, secure, spec-current **Model Context Protocol (MCP)** server library for Nim targeting **MCP 2025-03-26 / 2025-06-18** over `stdio` and Streamable HTTP (`mummyx`).

## Why?

- Zero runtime DLLs on Windows (no `std/re` / PCRE dependency)
- Clean `stdio` transport: logs strictly to `stderr`, mutex-protected writes with explicit `flushFile(stdout)`
- Thread-safe Streamable HTTP on `mummyx` with configurable `/mcp` path, mutex-protected `Mcp-Session-Id` lifecycle, `DELETE` teardown, and per-POST SSE progress streaming
- Built-in security: loopback-only default, refuses insecure non-loopback binds, CSPRNG tokens, constant-time compare, capability scopes, and wildcard `Host` / `Origin` DNS-rebinding checks
- Full tool metadata: `ToolAnnotations`, `isError`, `TextContent`, `ImageContent`, `notifications/progress`, and `notifications/cancelled`

## Quick Start

```nim
import std/[json, options]
import nim_mcp

let srv = newMcpServer("demo", "0.1.0")
srv.registerTool(
  "echo",
  "Echo text back",
  %*{"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
  proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
    okText(args["text"].getStr()),
  annotations = some(McpToolAnnotations(readOnlyHint: some(true))),
  requiredScopes = ["read"]
)

when isMainModule:
  newStdioTransport().serve(srv)
```

## License

MIT
