import std/[json, options, sets, unittest]
import nim_mcp

proc buildSampleServer(): McpServer =
  let srv = newMcpServer("test-server", "1.2.3", "Use tools safely.")

  srv.registerTool(
    "echo",
    "Echo text back",
    %*{"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
    proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
      okText("echo:" & args["text"].getStr()),
    annotations = some(McpToolAnnotations(readOnlyHint: some(true))),
    requiredScopes = ["read"]
  )

  srv.registerTool(
    "snap",
    "Return a synthetic image block",
    %*{"type": "object"},
    proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
      okResult(@[textContent("captured"), imageContent("AAECAw==", "image/webp")]),
    requiredScopes = ["read"]
  )

  srv.registerTool(
    "sleep_pc",
    "System sleep action with progress",
    %*{"type": "object"},
    proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
      ctx.sendProgress(10.0, some(100.0), "verified")
      if ctx.isCancelled():
        return errorResult("cancelled")
      ctx.sendProgress(100.0, some(100.0), "scheduled")
      okText("scheduled"),
    annotations = some(McpToolAnnotations(destructiveHint: some(true))),
    requiredScopes = ["system"]
  )

  srv.registerTool(
    "boom",
    "Raise a catchable error",
    %*{"type": "object"},
    proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
      raise newException(ValueError, "something failed")
  )

  return srv

suite "server":
  test "initialize negotiates protocol version and metadata":
    let srv = buildSampleServer()
    let req25 = parseMessage("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}""")
    let r25 = srv.handleRequest(req25).get()
    check r25.result["protocolVersion"].getStr() == "2025-03-26"
    check r25.result["serverInfo"]["name"].getStr() == "test-server"
    check r25.result["serverInfo"]["version"].getStr() == "1.2.3"
    check r25.result["instructions"].getStr() == "Use tools safely."

    let reqUnknown = parseMessage("""{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}""")
    let rUnknown = srv.handleRequest(reqUnknown).get()
    check rUnknown.result["protocolVersion"].getStr() == McpProtocolVersion

  test "notifications/initialized marks server initialized":
    let srv = buildSampleServer()
    check not srv.isInitialized()
    let n = parseMessage("""{"jsonrpc":"2.0","method":"notifications/initialized"}""")
    check srv.handleRequest(n).isNone
    check srv.isInitialized()

  test "tools/list includes annotations in registration order":
    let srv = buildSampleServer()
    let resp = srv.handleRequest(parseMessage("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""")).get()
    let tools = resp.result["tools"]
    check tools.len == 4
    check tools[0]["name"].getStr() == "echo"
    check tools[0]["annotations"]["readOnlyHint"].getBool() == true
    check tools[2]["name"].getStr() == "sleep_pc"
    check tools[2]["annotations"]["destructiveHint"].getBool() == true

  test "tools/call returns text and image content":
    let srv = buildSampleServer()
    let echoResp = srv.handleRequest(parseMessage(
      """{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}"""
    )).get()
    check echoResp.result["isError"].getBool() == false
    check echoResp.result["content"][0]["text"].getStr() == "echo:hi"

    let snapResp = srv.handleRequest(parseMessage(
      """{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"snap","arguments":{}}}"""
    )).get()
    check snapResp.result["content"].len == 2
    check snapResp.result["content"][1]["type"].getStr() == "image"
    check snapResp.result["content"][1]["mimeType"].getStr() == "image/webp"
    check snapResp.result["content"][1]["data"].getStr() == "AAECAw=="

  test "tools/call enforces capability scopes":
    let srv = buildSampleServer()
    let req = parseMessage("""{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"sleep_pc","arguments":{}}}""")
    let denied = srv.handleRequest(req, grantedScopes = toHashSet(["read"])).get()
    check denied.error.isSome
    check denied.error.get().code == McpForbidden

    let allowed = srv.handleRequest(req, grantedScopes = toHashSet(["system"])).get()
    check allowed.error.isNone
    check allowed.result["content"][0]["text"].getStr() == "scheduled"

  test "tools/call emits progress only when progressToken provided":
    let srv = buildSampleServer()
    var events: seq[string] = @[]
    let cb: ProgressCallback = proc(p: float, total: Option[float], msg: string) {.gcsafe.} =
      {.gcsafe.}:
        events.add(msg & ":" & $p)

    discard srv.handleRequest(
      parseMessage("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sleep_pc","arguments":{}}}"""),
      onProgress = cb
    )
    check events.len == 0

    discard srv.handleRequest(
      parseMessage("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sleep_pc","arguments":{},"_meta":{"progressToken":"pt-1"}}}"""),
      onProgress = cb
    )
    check events == @["verified:10.0", "scheduled:100.0"]

  test "notifications/cancelled is observable inside tool handler":
    let srv = buildSampleServer()
    let cancelMsg = parseMessage("""{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}""")
    check srv.handleRequest(cancelMsg).isNone
    check srv.isRequestCancelled(JsonRpcId(kind: jridInt, num: 99))

    let resp = srv.handleRequest(
      parseMessage("""{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"sleep_pc","arguments":{}}}""")
    ).get()
    check resp.result["isError"].getBool() == true
    check resp.result["content"][0]["text"].getStr() == "cancelled"
    # Cleared after completion
    check not srv.isRequestCancelled(JsonRpcId(kind: jridInt, num: 99))

  test "handler exceptions become isError tool results":
    let srv = buildSampleServer()
    let resp = srv.handleRequest(
      parseMessage("""{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"boom","arguments":{}}}""")
    ).get()
    check resp.error.isNone
    check resp.result["isError"].getBool() == true
    check resp.result["content"][0]["text"].getStr() == "something failed"

  test "tools/list filters by granted scopes and caches per scope key":
    let srv = buildSampleServer()
    let readResp = srv.handleRequest(
      parseMessage("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}"""),
      grantedScopes = toHashSet(["read"])
    ).get()
    let readTools = readResp.result["tools"]
    # echo, snap (read), boom (no requiredScopes) — sleep_pc (system) excluded!
    check readTools.len == 3
    for t in readTools:
      check t["name"].getStr() != "sleep_pc"

  test "tools/call propagates clientLabel and unregisterTool invalidates cache":
    let srv = newMcpServer("label-test", "0.1.0")
    srv.registerTool(
      "whoami",
      "Return clientLabel",
      %*{"type": "object"},
      proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
        okText(ctx.clientLabel)
    )
    let r = srv.handleRequest(
      parseMessage("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}"""),
      clientLabel = "macbook-air"
    ).get()
    check r.result["content"][0]["text"].getStr() == "macbook-air"
    check srv.unregisterTool("whoami")
    check not srv.hasTool("whoami")
    let rList = srv.handleRequest(parseMessage("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""")).get()
    check rList.result["tools"].len == 0

  test "unknown method and unknown tool return proper errors":
    let srv = buildSampleServer()
    let mErr = srv.handleRequest(parseMessage("""{"jsonrpc":"2.0","id":1,"method":"nope/method"}""")).get()
    check mErr.error.get().code == JsonRpcMethodNotFound

    let tErr = srv.handleRequest(parseMessage("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"missing"}}""")).get()
    check tErr.error.get().code == JsonRpcMethodNotFound
