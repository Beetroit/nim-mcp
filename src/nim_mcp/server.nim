## Core MCP server dispatcher with thread-safe tool registry,
## capability negotiation, scope enforcement, progress callbacks, and cancellation.

import std/[json, locks, options, sets, tables]
import ./[jsonrpc, types]

type
  RegisteredTool = object
    def: McpToolDef
    handler: McpToolHandler

  McpServer* = ref object
    info*: McpServerInfo
    lock: Lock
    tools: Table[string, RegisteredTool]
    toolOrder: seq[string]
    cancelledIds: HashSet[string]
    initialized: bool
    onNotification*: McpNotificationHandler

proc newMcpServer*(
  name: string,
  version: string = "0.1.0",
  instructions: string = ""
): McpServer =
  ## Create a new MCP server instance.
  result = McpServer(
    info: McpServerInfo(name: name, version: version, instructions: instructions),
    tools: initTable[string, RegisteredTool](),
    toolOrder: @[],
    cancelledIds: initHashSet[string](),
    initialized: false
  )
  initLock(result.lock)

proc registerTool*(
  server: McpServer,
  name: string,
  description: string,
  inputSchema: JsonNode,
  handler: McpToolHandler,
  annotations: Option[McpToolAnnotations] = none(McpToolAnnotations),
  requiredScopes: openArray[string] = []
) =
  ## Register (or replace) an MCP tool with optional annotations and required scopes.
  doAssert name.len > 0, "Tool name must not be empty."
  doAssert handler != nil, "Tool handler must not be nil."
  var scopeSet = initHashSet[string]()
  for s in requiredScopes:
    if s.len > 0:
      scopeSet.incl(s)
  let def = McpToolDef(
    name: name,
    description: description,
    inputSchema: (if inputSchema != nil: inputSchema else: %*{"type": "object"}),
    annotations: annotations,
    requiredScopes: scopeSet
  )
  withLock server.lock:
    if name notin server.tools:
      server.toolOrder.add(name)
    server.tools[name] = RegisteredTool(def: def, handler: handler)

proc hasTool*(server: McpServer, name: string): bool {.gcsafe.} =
  {.gcsafe.}:
    withLock server.lock:
      result = name in server.tools

proc listTools*(server: McpServer): seq[McpToolDef] {.gcsafe.} =
  {.gcsafe.}:
    withLock server.lock:
      result = @[]
      for name in server.toolOrder:
        result.add(server.tools[name].def)

proc isInitialized*(server: McpServer): bool {.gcsafe.} =
  {.gcsafe.}:
    withLock server.lock:
      result = server.initialized

proc markCancelled*(server: McpServer, requestId: JsonRpcId) {.gcsafe.} =
  let key = idToKey(requestId)
  if key.len == 0:
    return
  {.gcsafe.}:
    withLock server.lock:
      server.cancelledIds.incl(key)

proc isRequestCancelled*(server: McpServer, requestId: JsonRpcId): bool {.gcsafe.} =
  let key = idToKey(requestId)
  if key.len == 0:
    return false
  {.gcsafe.}:
    withLock server.lock:
      result = key in server.cancelledIds

proc clearCancelled*(server: McpServer, requestId: JsonRpcId) {.gcsafe.} =
  let key = idToKey(requestId)
  if key.len == 0:
    return
  {.gcsafe.}:
    withLock server.lock:
      server.cancelledIds.excl(key)

proc handleNotification*(server: McpServer, msg: JsonRpcMessage) {.gcsafe.} =
  ## Handle incoming JSON-RPC notifications (no response is emitted).
  case msg.`method`
  of "notifications/initialized":
    {.gcsafe.}:
      withLock server.lock:
        server.initialized = true
  of "notifications/cancelled":
    if msg.params.isSome and msg.params.get().kind == JObject:
      let p = msg.params.get()
      if p.hasKey("requestId") and p["requestId"].kind != JNull:
        try:
          server.markCancelled(parseId(p["requestId"]))
        except JsonRpcParseDefect:
          discard
  else:
    discard

  if server.onNotification != nil:
    let p = if msg.params.isSome: msg.params.get() else: newJObject()
    server.onNotification(msg.`method`, p)

proc extractProgressToken(params: Option[JsonNode]): Option[JsonNode] =
  if params.isNone or params.get().kind != JObject:
    return none(JsonNode)
  let p = params.get()
  if p.hasKey("_meta") and p["_meta"].kind == JObject:
    let meta = p["_meta"]
    if meta.hasKey("progressToken") and meta["progressToken"].kind in {JString, JInt}:
      return some(meta["progressToken"])
  return none(JsonNode)

proc handleInitialize(server: McpServer, msg: JsonRpcMessage): JsonRpcResponse =
  var requestedVersion = McpProtocolVersion
  if msg.params.isSome and msg.params.get().kind == JObject:
    let p = msg.params.get()
    if p.hasKey("protocolVersion") and p["protocolVersion"].kind == JString:
      requestedVersion = p["protocolVersion"].getStr()

  var payload = %*{
    "protocolVersion": negotiateProtocolVersion(requestedVersion),
    "capabilities": {
      "tools": {"listChanged": false},
      "logging": {}
    },
    "serverInfo": {
      "name": server.info.name,
      "version": server.info.version
    }
  }
  if server.info.instructions.len > 0:
    payload["instructions"] = %server.info.instructions
  makeResponse(msg.id, payload)

proc handleToolsList(server: McpServer, msg: JsonRpcMessage): JsonRpcResponse =
  var arr = newJArray()
  for def in server.listTools():
    arr.add(def.toJson())
  makeResponse(msg.id, %*{"tools": arr})

proc handleToolsCall(
  server: McpServer,
  msg: JsonRpcMessage,
  grantedScopes: HashSet[string],
  sessionId: string,
  onProgress: ProgressCallback,
  onLog: LogCallback
): JsonRpcResponse {.gcsafe.} =
  if msg.params.isNone or msg.params.get().kind != JObject:
    return makeError(msg.id, JsonRpcInvalidParams, "tools/call requires an object 'params'.")
  let p = msg.params.get()
  if not p.hasKey("name") or p["name"].kind != JString or p["name"].getStr().len == 0:
    return makeError(msg.id, JsonRpcInvalidParams, "tools/call requires a non-empty string 'name'.")

  let toolName = p["name"].getStr()
  let args =
    if p.hasKey("arguments") and p["arguments"].kind == JObject:
      p["arguments"]
    elif p.hasKey("arguments") and p["arguments"].kind != JNull:
      return makeError(msg.id, JsonRpcInvalidParams, "tools/call 'arguments' must be an object.")
    else:
      newJObject()

  var found = false
  var entry: RegisteredTool
  {.gcsafe.}:
    withLock server.lock:
      if toolName in server.tools:
        found = true
        entry = server.tools[toolName]

  if not found:
    return makeError(msg.id, JsonRpcMethodNotFound, "Unknown tool: " & toolName)

  let ctx = McpRequestContext(
    requestId: msg.id,
    sessionId: sessionId,
    progressToken: extractProgressToken(msg.params),
    grantedScopes: grantedScopes,
    onProgress: onProgress,
    onLog: onLog,
    isCancelledFn: proc(): bool {.gcsafe.} = server.isRequestCancelled(msg.id)
  )

  if not ctx.hasScope(entry.def.requiredScopes):
    return makeError(msg.id, McpForbidden, "Forbidden: missing required scope for tool '" & toolName & "'.")

  defer:
    server.clearCancelled(msg.id)

  try:
    let toolRes = entry.handler(ctx, args)
    return makeResponse(msg.id, toolRes.toJson())
  except McpError as e:
    return makeError(msg.id, e.code, e.msg)
  except CatchableError as e:
    return makeResponse(msg.id, errorResult(e.msg).toJson())

proc handleRequest*(
  server: McpServer,
  msg: JsonRpcMessage,
  grantedScopes: HashSet[string] = toHashSet(["*"]),
  sessionId: string = "",
  onProgress: ProgressCallback = nil,
  onLog: LogCallback = nil
): Option[JsonRpcResponse] {.gcsafe.} =
  ## Dispatch a parsed JSON-RPC message. Returns none for notifications.
  if msg.isNotification():
    server.handleNotification(msg)
    return none(JsonRpcResponse)

  case msg.`method`
  of "initialize":
    return some(server.handleInitialize(msg))
  of "ping":
    return some(makeResponse(msg.id, newJObject()))
  of "tools/list":
    return some(server.handleToolsList(msg))
  of "tools/call":
    return some(server.handleToolsCall(msg, grantedScopes, sessionId, onProgress, onLog))
  of "logging/setLevel":
    return some(makeResponse(msg.id, newJObject()))
  else:
    return some(makeError(msg.id, JsonRpcMethodNotFound, "Method not found: " & msg.`method`))
