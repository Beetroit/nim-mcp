## Streamable HTTP transport for MCP servers built on mummyx.
## Implements MCP 2025-03-26 / 2025-06-18 semantics:
## - Configurable endpoint path (default "/mcp")
## - POST JSON mode and per-request SSE streaming mode (for progress notifications)
## - Mutex-protected Mcp-Session-Id lifecycle + DELETE teardown
## - Mandatory Host/Origin DNS-rebinding checks and scoped Bearer auth
## - Zero stdout debug logging (diagnostics go to stderr only)

import std/[json, locks, options, sets, strutils, tables, times]
import mummy, mummy/routers
import ./[jsonrpc, security, server, types]

type
  SessionInfo* = object
    id*: string
    label*: string
    scopes*: HashSet[string]
    createdAt*: float
    lastSeenAt*: float

  HttpConfig* = object
    host*: string
    port*: int
    path*: string
    security*: SecurityConfig
    allowInsecureNoAuth*: bool
    sessionTtlSeconds*: float

  HttpTransport* = ref object
    config*: HttpConfig
    server*: McpServer
    mummyServer*: Server
    sessionsLock: Lock
    sessions: Table[string, SessionInfo]
    sseSeq: int64

proc newHttpConfig*(
  host: string = "127.0.0.1",
  port: int = 8765,
  path: string = "/mcp",
  security: SecurityConfig = newDefaultSecurityConfig(),
  allowInsecureNoAuth: bool = false,
  sessionTtlSeconds: float = 3600.0
): HttpConfig =
  var normPath = path.strip()
  if normPath.len == 0 or not normPath.startsWith("/"):
    normPath = "/" & normPath
  if normPath.len > 1 and normPath.endsWith("/"):
    normPath = normPath[0 .. ^2]
  HttpConfig(
    host: host,
    port: port,
    path: normPath,
    security: security,
    allowInsecureNoAuth: allowInsecureNoAuth,
    sessionTtlSeconds: sessionTtlSeconds
  )

proc newHttpTransport*(server: McpServer, config: HttpConfig = newHttpConfig()): HttpTransport =
  ## Create a Streamable HTTP transport bound to `server`.
  ## Refuses insecure non-loopback configuration without explicit opt-in.
  let hasAuth = config.security.requireAuth or config.security.tokens.len > 0
  if not isLoopbackHost(config.host) and not hasAuth and not config.allowInsecureNoAuth:
    raise newException(
      ValueError,
      "Refusing to bind non-loopback host '" & config.host &
      "' without authentication enabled. Configure Bearer tokens or set allowInsecureNoAuth=true."
    )
  result = HttpTransport(
    config: config,
    server: server,
    sessions: initTable[string, SessionInfo]()
  )
  initLock(result.sessionsLock)

proc getHeaderCI(headers: HttpHeaders, name: string): string {.gcsafe.} =
  let needle = name.toLowerAscii()
  for (k, v) in headers:
    if k.toLowerAscii() == needle:
      return v
  return ""

proc parseAcceptQuality(acceptHeader: string, target: string): float {.gcsafe.} =
  result = 0.0
  if acceptHeader.len == 0:
    return
  for rawPart in acceptHeader.split(','):
    let part = rawPart.strip().toLowerAscii()
    if part.len == 0:
      continue
    let pieces = part.split(';')
    let media = pieces[0].strip()
    if media == target or media == "*/*":
      var q = 1.0
      for extra in pieces[1 .. ^1]:
        let kv = extra.strip().split('=')
        if kv.len == 2 and kv[0].strip() == "q":
          try:
            q = parseFloat(kv[1].strip())
          except ValueError:
            q = 1.0
      if media == target:
        return q
      result = max(result, q * 0.5)

proc hasProgressToken(msg: JsonRpcMessage): bool {.gcsafe.} =
  if msg.params.isNone or msg.params.get().kind != JObject:
    return false
  let p = msg.params.get()
  p.hasKey("_meta") and p["_meta"].kind == JObject and
    p["_meta"].hasKey("progressToken") and p["_meta"]["progressToken"].kind in {JString, JInt}

proc nextEventId(transport: HttpTransport): string {.gcsafe.} =
  {.gcsafe.}:
    withLock transport.sessionsLock:
      inc transport.sseSeq
      result = $transport.sseSeq

proc pruneExpiredSessionsLocked(transport: HttpTransport, nowSec: float) {.gcsafe.} =
  if transport.config.sessionTtlSeconds <= 0:
    return
  var expired: seq[string] = @[]
  for sid, info in transport.sessions:
    if (nowSec - info.lastSeenAt) > transport.config.sessionTtlSeconds:
      expired.add(sid)
  for sid in expired:
    transport.sessions.del(sid)

proc createSession(transport: HttpTransport, label: string, scopes: HashSet[string]): string {.gcsafe.} =
  let sid = generateToken(16)
  let nowSec = epochTime()
  {.gcsafe.}:
    withLock transport.sessionsLock:
      transport.pruneExpiredSessionsLocked(nowSec)
      transport.sessions[sid] = SessionInfo(
        id: sid,
        label: label,
        scopes: scopes,
        createdAt: nowSec,
        lastSeenAt: nowSec
      )
  return sid

proc touchSession(transport: HttpTransport, sid: string): bool {.gcsafe.} =
  if sid.len == 0:
    return false
  let nowSec = epochTime()
  {.gcsafe.}:
    withLock transport.sessionsLock:
      transport.pruneExpiredSessionsLocked(nowSec)
      if sid in transport.sessions:
        transport.sessions[sid].lastSeenAt = nowSec
        return true
  return false

proc deleteSession(transport: HttpTransport, sid: string): bool {.gcsafe.} =
  if sid.len == 0:
    return false
  {.gcsafe.}:
    withLock transport.sessionsLock:
      if sid in transport.sessions:
        transport.sessions.del(sid)
        return true
  return false

proc activeSessionCount*(transport: HttpTransport): int {.gcsafe.} =
  {.gcsafe.}:
    withLock transport.sessionsLock:
      result = transport.sessions.len

proc makeJsonHeaders(sessionId: string = ""): HttpHeaders {.gcsafe.} =
  result = emptyHttpHeaders()
  result["Content-Type"] = "application/json"
  result["Cache-Control"] = "no-cache"
  if sessionId.len > 0:
    result["Mcp-Session-Id"] = sessionId

proc respondJsonError(request: Request, statusCode: int, message: string) {.gcsafe.} =
  let body = $(%*{"error": message})
  request.respond(statusCode, makeJsonHeaders(), body)

proc handleMcpRequest*(transport: HttpTransport, request: Request) {.gcsafe.} =
  let remoteIp = request.remoteAddress
  if not isIpAllowed(remoteIp, transport.config.security.allowedIps):
    respondJsonError(request, 403, "Forbidden: client IP not allowed.")
    return

  let hostHeader = getHeaderCI(request.headers, "Host")
  if not isHostAllowed(hostHeader, transport.config.security.allowedHosts):
    respondJsonError(request, 421, "Misdirected Request: invalid Host header.")
    return

  let originHeader = getHeaderCI(request.headers, "Origin")
  if originHeader.len > 0 and not isOriginAllowed(originHeader, transport.config.security.allowedHosts):
    respondJsonError(request, 403, "Forbidden: invalid Origin header.")
    return

  if request.httpMethod == "OPTIONS":
    var h = emptyHttpHeaders()
    h["Allow"] = "GET, POST, DELETE, OPTIONS"
    h["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    h["Access-Control-Allow-Headers"] = "Content-Type, Accept, Authorization, Mcp-Session-Id, Last-Event-ID"
    request.respond(204, h, "")
    return

  let authHeader = getHeaderCI(request.headers, "Authorization")
  let auth = authenticate(transport.config.security, authHeader)
  if not auth.ok:
    respondJsonError(request, auth.statusCode, auth.error)
    return

  let incomingSid = getHeaderCI(request.headers, "Mcp-Session-Id")

  case request.httpMethod
  of "DELETE":
    if incomingSid.len == 0:
      respondJsonError(request, 400, "Missing Mcp-Session-Id header.")
      return
    if transport.deleteSession(incomingSid):
      request.respond(204, emptyHttpHeaders(), "")
    else:
      respondJsonError(request, 404, "Session not found.")
    return

  of "GET":
    let info = %*{
      "server": {
        "name": transport.server.info.name,
        "version": transport.server.info.version
      },
      "transport": "streamable-http",
      "path": transport.config.path,
      "protocolVersion": McpProtocolVersion
    }
    request.respond(200, makeJsonHeaders(incomingSid), $info)
    return

  of "POST":
    if request.body.len == 0:
      let err = makeError(JsonRpcId(kind: jridNone), JsonRpcInvalidRequest, "Empty request body.")
      request.respond(400, makeJsonHeaders(incomingSid), $err)
      return

    var msg: JsonRpcMessage
    try:
      msg = parseMessage(request.body)
    except JsonRpcParseDefect as e:
      let err = makeError(JsonRpcId(kind: jridNone), e.code, e.msg)
      request.respond(400, makeJsonHeaders(incomingSid), $err)
      return

    var sessionId = incomingSid
    if msg.`method` == "initialize":
      if sessionId.len == 0:
        sessionId = transport.createSession(auth.label, auth.scopes)
      else:
        discard transport.touchSession(sessionId)
    elif sessionId.len > 0:
      discard transport.touchSession(sessionId)

    let acceptHeader = getHeaderCI(request.headers, "Accept")
    let sseQ = parseAcceptQuality(acceptHeader, "text/event-stream")
    let jsonQ = parseAcceptQuality(acceptHeader, "application/json")
    let useSse =
      not msg.isNotification() and
      sseQ > 0.0 and
      (sseQ > jsonQ or hasProgressToken(msg))

    if useSse:
      var sseHeaders = emptyHttpHeaders()
      if sessionId.len > 0:
        sseHeaders["Mcp-Session-Id"] = sessionId
      let sse = request.respondSSE(sseHeaders, setCorsHeaders = false)
      let progressToken =
        if hasProgressToken(msg):
          some(msg.params.get()["_meta"]["progressToken"])
        else:
          none(JsonNode)

      let onProgress: ProgressCallback =
        proc(progress: float, total: Option[float], message: string) {.gcsafe.} =
          if sse.active and progressToken.isSome:
            let evt = makeProgressNotification(progressToken.get(), progress, total, message)
            sse.send(SSEEvent(
              event: some("message"),
              data: $evt,
              id: some(transport.nextEventId())
            ))

      let onLog: LogCallback =
        proc(level: string, message: string) {.gcsafe.} =
          if sse.active:
            let evt = makeLogNotification(level, message, transport.server.info.name)
            sse.send(SSEEvent(
              event: some("message"),
              data: $evt,
              id: some(transport.nextEventId())
            ))

      try:
        let respOpt = transport.server.handleRequest(
          msg,
          grantedScopes = auth.scopes,
          sessionId = sessionId,
          onProgress = onProgress,
          onLog = onLog
        )
        if respOpt.isSome and sse.active:
          sse.send(SSEEvent(
            event: some("message"),
            data: $respOpt.get(),
            id: some(transport.nextEventId())
          ))
      finally:
        sse.close()
      return

    # Standard JSON response mode
    let respOpt = transport.server.handleRequest(
      msg,
      grantedScopes = auth.scopes,
      sessionId = sessionId
    )
    if respOpt.isNone:
      request.respond(202, makeJsonHeaders(sessionId), "")
    else:
      request.respond(200, makeJsonHeaders(sessionId), $respOpt.get())

  else:
    respondJsonError(request, 405, "Method not allowed.")

proc buildRouter*(transport: HttpTransport): Router =
  ## Build a mummyx Router wired to the configured MCP endpoint path.
  result = Router()
  let path = transport.config.path
  let handler = proc(request: Request) {.gcsafe.} =
    transport.handleMcpRequest(request)
  result.get(path, handler)
  result.post(path, handler)
  result.delete(path, handler)
  result.options(path, handler)

proc start*(transport: HttpTransport) =
  ## Start the mummyx Streamable HTTP server (blocks until close() is called).
  transport.mummyServer = newServer(transport.buildRouter())
  stderr.writeLine(
    "[nim-mcp] Streamable HTTP listening on http://" &
    transport.config.host & ":" & $transport.config.port & transport.config.path
  )
  stderr.flushFile()
  transport.mummyServer.serve(Port(transport.config.port), transport.config.host)

proc close*(transport: HttpTransport) {.gcsafe.} =
  ## Stop the HTTP server if running.
  if transport.mummyServer != nil:
    transport.mummyServer.close()
