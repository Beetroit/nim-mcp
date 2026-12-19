import std/[json, locks, options, unittest]
import nim_mcp

var captureLock: Lock
var capturedLines: seq[string] = @[]
initLock(captureLock)

proc recordLine(line: string) {.gcsafe.} =
  {.gcsafe.}:
    withLock captureLock:
      capturedLines.add(line)

proc takeLines(): seq[string] =
  withLock captureLock:
    result = capturedLines
    capturedLines = @[]

suite "stdio":
  test "streams progress notifications before final single-line response":
    discard takeLines()
    let srv = newMcpServer("stdio-test", "0.1.0")
    srv.registerTool(
      "long_op",
      "Emit progress then finish",
      %*{"type": "object"},
      proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
        ctx.sendProgress(25.0, some(100.0), "step1")
        ctx.sendLog("info", "working")
        ctx.sendProgress(100.0, some(100.0), "done")
        okText("finished")
    )

    let tr = newCustomStdioTransport(recordLine)
    tr.processLine(srv, """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"long_op","arguments":{},"_meta":{"progressToken":"p1"}}}""")

    let lines = takeLines()
    check lines.len == 4
    let m0 = parseJson(lines[0])
    let m1 = parseJson(lines[1])
    let m2 = parseJson(lines[2])
    let m3 = parseJson(lines[3])
    check m0["method"].getStr() == "notifications/progress"
    check m0["params"]["message"].getStr() == "step1"
    check m1["method"].getStr() == "notifications/message"
    check m1["params"]["data"].getStr() == "working"
    check m2["method"].getStr() == "notifications/progress"
    check m2["params"]["progress"].getFloat() == 100.0
    check m3["id"].getInt() == 1
    check m3["result"]["content"][0]["text"].getStr() == "finished"

  test "blank lines are ignored and notifications produce no output":
    discard takeLines()
    let srv = newMcpServer("stdio-test", "0.1.0")
    let tr = newCustomStdioTransport(recordLine)
    tr.processLine(srv, "   ")
    tr.processLine(srv, """{"jsonrpc":"2.0","method":"notifications/initialized"}""")
    check takeLines().len == 0
    check srv.isInitialized()

  test "malformed input returns JSON-RPC parse error":
    discard takeLines()
    let srv = newMcpServer("stdio-test", "0.1.0")
    let tr = newCustomStdioTransport(recordLine)
    tr.processLine(srv, "{bad")
    let lines = takeLines()
    check lines.len == 1
    let err = parseJson(lines[0])
    check err["error"]["code"].getInt() == JsonRpcParseError
