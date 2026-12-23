import std/[httpclient, json, net, options, os, sets, strutils, unittest]
import zippy
import nim_mcp

const TestPort = 18923
const TestToken = "test-secret-token-xyz"

proc serverThread(transport: HttpTransport) {.thread.} =
  transport.start()

proc buildHttpTestTransport(): HttpTransport =
  let srv = newMcpServer("http-test", "0.1.0")
  srv.registerTool(
    "sleep_sim",
    "Simulate a terminal system action with progress",
    %*{"type": "object"},
    proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
      ctx.sendProgress(10.0, some(100.0), "checking")
      ctx.sendProgress(90.0, some(100.0), "scheduling")
      okText("scheduled"),
    requiredScopes = ["system"]
  )
  srv.registerTool(
    "ping_text",
    "Simple read-only tool",
    %*{"type": "object"},
    proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} =
      okText("pong"),
    requiredScopes = ["read"]
  )

  var sec = newDefaultSecurityConfig(requireAuth = true)
  sec.allowedHosts.add("*.ts.net:*")
  sec.tokens.add(ScopedToken(label: "owner", token: TestToken, scopes: toHashSet(["*"])))
  sec.tokens.add(ScopedToken(label: "readonly", token: "read-only-token", scopes: toHashSet(["read"])))

  let cfg = newHttpConfig(host = "127.0.0.1", port = TestPort, path = "/mcp", security = sec)
  newHttpTransport(srv, cfg)

suite "http":
  test "refuses non-loopback bind without auth":
    let srv = newMcpServer("sec-test", "0.1.0")
    let insecureCfg = newHttpConfig(
      host = "0.0.0.0",
      port = 18924,
      security = newDefaultSecurityConfig(requireAuth = false)
    )
    expect ValueError:
      discard newHttpTransport(srv, insecureCfg)

  test "end-to-end Streamable HTTP JSON, SSE progress, sessions, and security":
    let transport = buildHttpTestTransport()
    var thr: Thread[HttpTransport]
    createThread(thr, serverThread, transport)
    sleep(250)

    try:
      let url = "http://127.0.0.1:" & $TestPort & "/mcp"
      let client = newHttpClient(timeout = 5000)
      defer: client.close()

      # Missing auth -> 401
      client.headers = newHttpHeaders({"Content-Type": "application/json"})
      let rUnauth = client.request(url, HttpPost, """{"jsonrpc":"2.0","id":1,"method":"ping"}""")
      check rUnauth.code == Http401

      # Bad Origin -> 403
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Authorization": "Bearer " & TestToken,
        "Origin": "https://evil.example.com"
      })
      let rBadOrigin = client.request(url, HttpPost, """{"jsonrpc":"2.0","id":1,"method":"ping"}""")
      check rBadOrigin.code == Http403

      # Bad Host -> 421
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Authorization": "Bearer " & TestToken,
        "Host": "evil.example.com"
      })
      let rBadHost = client.request(url, HttpPost, """{"jsonrpc":"2.0","id":1,"method":"ping"}""")
      check rBadHost.code == Http421

      # OPTIONS preflight -> 204
      client.headers = newHttpHeaders({"Origin": "http://localhost:3000"})
      let rOpt = client.request(url, HttpOptions, "")
      check rOpt.code == Http204

      # Initialize -> 200 + Mcp-Session-Id
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer " & TestToken
      })
      let rInit = client.request(url, HttpPost,
        """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"""
      )
      check rInit.code == Http200
      let initJson = parseJson(rInit.body)
      check initJson["result"]["protocolVersion"].getStr() == "2025-03-26"
      let sid = rInit.headers.getOrDefault("Mcp-Session-Id")
      check sid.len > 0
      check transport.activeSessionCount() == 1

      # GET info -> 200 + security headers
      let rGet = client.request(url, HttpGet, "")
      check rGet.code == Http200
      check parseJson(rGet.body)["transport"].getStr() == "streamable-http"
      check rGet.headers.getOrDefault("X-Content-Type-Options") == "nosniff"
      check rGet.headers.getOrDefault("Referrer-Policy") == "no-referrer"

      # Gzip compression for large JSON payloads (register a verbose tool briefly)
      let bigDesc = repeat("Detailed description for gzip compression test. ", 40)
      transport.server.registerTool("big_doc", bigDesc, %*{"type": "object"},
        proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe.} = okText("ok"))
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Authorization": "Bearer " & TestToken,
        "Mcp-Session-Id": sid
      })
      let rGz = client.request(url, HttpPost, """{"jsonrpc":"2.0","id":77,"method":"tools/list"}""")
      check rGz.code == Http200
      check rGz.headers.getOrDefault("Content-Encoding") == "gzip"
      let decodedGz = uncompress(rGz.body, dfGzip)
      check "big_doc" in decodedGz
      check rGz.body.len < decodedGz.len
      discard transport.server.unregisterTool("big_doc")

      # Exact Origin reflection when Origin is allowed
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Authorization": "Bearer " & TestToken,
        "Origin": "http://localhost:3000",
        "Mcp-Session-Id": sid
      })
      let rOrigOk = client.request(url, HttpPost, """{"jsonrpc":"2.0","id":78,"method":"ping"}""")
      check rOrigOk.code == Http200
      check rOrigOk.headers.getOrDefault("Access-Control-Allow-Origin") == "http://localhost:3000"

      # Strict session check: unknown Mcp-Session-Id -> 404
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Authorization": "Bearer " & TestToken,
        "Mcp-Session-Id": "nonexistent-session-id"
      })
      let rBadSid = client.request(url, HttpPost, """{"jsonrpc":"2.0","id":79,"method":"ping"}""")
      check rBadSid.code == Http404

      # Cross-token DELETE -> 403
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Authorization": "Bearer read-only-token",
        "Mcp-Session-Id": sid
      })
      let rDelDenied = client.request(url, HttpDelete, "")
      check rDelDenied.code == Http403

      # Empty POST -> 400
      let rEmpty = client.request(url, HttpPost, "")
      check rEmpty.code == Http400

      # Scope enforcement with read-only token
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer read-only-token",
        "Mcp-Session-Id": sid
      })
      let rDenied = client.request(url, HttpPost,
        """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sleep_sim","arguments":{}}}"""
      )
      check rDenied.code == Http200
      check parseJson(rDenied.body)["error"]["code"].getInt() == McpForbidden

      # Notification -> 202
      let rNotif = client.request(url, HttpPost,
        """{"jsonrpc":"2.0","method":"notifications/initialized"}"""
      )
      check rNotif.code == Http202

      # SSE streaming with progressToken (read raw HTTP bytes since std/httpclient skips headerless SSE bodies)
      let sock = newSocket()
      sock.connect("127.0.0.1", Port(TestPort))
      let bodyPayload = """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sleep_sim","arguments":{},"_meta":{"progressToken":"pt-http"}}}"""
      let rawReq =
        "POST /mcp HTTP/1.1\r\n" &
        "Host: 127.0.0.1:" & $TestPort & "\r\n" &
        "Content-Type: application/json\r\n" &
        "Accept: application/json, text/event-stream\r\n" &
        "Authorization: Bearer " & TestToken & "\r\n" &
        "Mcp-Session-Id: " & sid & "\r\n" &
        "Content-Length: " & $bodyPayload.len & "\r\n" &
        "Connection: close\r\n\r\n" &
        bodyPayload
      sock.send(rawReq)
      var rawSse = ""
      var chunk = newString(4096)
      while true:
        let n = sock.recv(chunk, 4096, timeout = 2000)
        if n <= 0:
          break
        rawSse.add(chunk[0 ..< n])
      sock.close()

      check "HTTP/1.1 200" in rawSse
      check "text/event-stream" in rawSse
      check "Access-Control-Allow-Origin" notin rawSse
      check "notifications/progress" in rawSse
      check "checking" in rawSse
      check "scheduling" in rawSse
      check "scheduled" in rawSse

      # DELETE session -> 204, second DELETE -> 404
      client.headers = newHttpHeaders({
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer " & TestToken,
        "Mcp-Session-Id": sid
      })
      let rDel = client.request(url, HttpDelete, "")
      check rDel.code == Http204
      check transport.activeSessionCount() == 0

      let rDel2 = client.request(url, HttpDelete, "")
      check rDel2.code == Http404
    finally:
      transport.close()
      joinThread(thr)
