## Core MCP server dispatcher with thread-safe tool registry,
## capability negotiation, scope enforcement, progress callbacks, and cancellation.

import std/[algorithm, json, locks, options, sets, strutils, tables]
import ./[jsonrpc, types]

const MaxCancelledIds = 4096

type
  RegisteredTool = object
    def: McpToolDef
    handler: McpToolHandler

  McpServer* = ref object
    info*: McpServerInfo
    lock: Lock
    tools: Table[string, RegisteredTool]
    toolOrder: seq[string]
    toolsListCache: Table[string, JsonNode]
    filterToolsByScopes*: bool
    toolsListChanged*: bool
    toolFilter: ToolFilterFn
    cancelledIds: HashSet[string]
    cancelledOrder: seq[string]
    initialized: bool
    onNotification*: McpNotificationHandler

proc newMcpServer*(
  name: string,
  version: string = "0.1.0",
  instructions: string = "",
  filterToolsByScopes: bool = true,
  toolsListChanged: bool = false
): McpServer =
  ## Create a new MCP server instance.
  result = McpServer(
    info: McpServerInfo(name: name, version: version, instructions: instructions),
    tools: initTable[string, RegisteredTool](),
    toolOrder: @[],
    toolsListCache: initTable[string, JsonNode](),
    filterToolsByScopes: filterToolsByScopes,
    toolsListChanged: toolsListChanged,
    cancelledIds: initHashSet[string](),
    cancelledOrder: @[],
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
  requiredScopes: openArray[string] = [],
  category: string = "",
  tags: openArray[string] = []
) =
  ## Register (or replace) an MCP tool with optional annotations, category/tags, and required scopes.
  doAssert name.len > 0, "Tool name must not be empty."
  doAssert handler != nil, "Tool handler must not be nil."
  var scopeSet = initHashSet[string]()
  for s in requiredScopes:
    if s.len > 0:
      scopeSet.incl(s)
  var tagSeq: seq[string] = @[]
  for t in tags:
    if t.len > 0:
      tagSeq.add(t)
  let def = McpToolDef(
    name: name,
    description: description,
    inputSchema: (if inputSchema != nil: inputSchema else: %*{"type": "object"}),
    annotations: annotations,
    requiredScopes: scopeSet,
    category: category,
    tags: tagSeq
  )
  withLock server.lock:
    if name notin server.tools:
      server.toolOrder.add(name)
    server.tools[name] = RegisteredTool(def: def, handler: handler)
    server.toolsListCache.clear()

proc unregisterTool*(server: McpServer, name: string): bool {.gcsafe.} =
  {.gcsafe.}:
    withLock server.lock:
      if name notin server.tools:
        return false
      server.tools.del(name)
      var idx = -1
      for i, n in server.toolOrder:
        if n == name:
          idx = i
          break
      if idx >= 0:
        server.toolOrder.delete(idx)
      server.toolsListCache.clear()
      return true

proc setToolFilter*(server: McpServer, filter: ToolFilterFn) {.gcsafe.} =
  {.gcsafe.}:
    withLock server.lock:
      server.toolFilter = filter
      server.toolsListCache.clear()

proc invalidateToolsCache*(server: McpServer) {.gcsafe.} =
  {.gcsafe.}:
    withLock server.lock:
      server.toolsListCache.clear()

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
      if key notin server.cancelledIds:
        while server.cancelledOrder.len >= MaxCancelledIds:
          let oldest = server.cancelledOrder[0]
          server.cancelledOrder.delete(0)
          server.cancelledIds.excl(oldest)
        server.cancelledIds.incl(key)
        server.cancelledOrder.add(key)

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
      if key in server.cancelledIds:
        server.cancelledIds.excl(key)
        for i, k in server.cancelledOrder:
          if k == key:
            server.cancelledOrder.delete(i)
            break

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
      "tools": {"listChanged": server.toolsListChanged},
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

proc scopeCacheKey(scopes: HashSet[string]): string {.gcsafe.} =
  if "*" in scopes:
    return "*"
  var list: seq[string] = @[]
  for s in scopes:
    list.add(s)
  list.sort()
  list.join(",")

proc scopesAllowTool(granted, required: HashSet[string]): bool {.inline, gcsafe.} =
  if required.len == 0 or "*" in granted:
    return true
  for s in required:
    if s notin granted:
      return false
  true

proc handleToolsList(server: McpServer, msg: JsonRpcMessage, grantedScopes: HashSet[string]): JsonRpcResponse {.gcsafe.} =
  let cacheKey = if server.filterToolsByScopes: scopeCacheKey(grantedScopes) else: "*"
  var cachedPayload: JsonNode = nil
  {.gcsafe.}:
    withLock server.lock:
      if cacheKey in server.toolsListCache:
        cachedPayload = server.toolsListCache[cacheKey]
      else:
        var arr = newJArray()
        for name in server.toolOrder:
          let def = server.tools[name].def
          if server.filterToolsByScopes and not scopesAllowTool(grantedScopes, def.requiredScopes):
            continue
          if server.toolFilter != nil and not server.toolFilter(def, grantedScopes):
            continue
          arr.add(def.toJson())
        cachedPayload = %*{"tools": arr}
        server.toolsListCache[cacheKey] = cachedPayload
  makeResponse(msg.id, cachedPayload)

proc handleToolsCall(
  server: McpServer,
  msg: JsonRpcMessage,
  grantedScopes: HashSet[string],
  sessionId: string,
  clientLabel: string,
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
    clientLabel: (if clientLabel.len > 0: clientLabel else: "local"),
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
  clientLabel: string = "local",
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
    return some(server.handleToolsList(msg, grantedScopes))
  of "tools/call":
    return some(server.handleToolsCall(msg, grantedScopes, sessionId, clientLabel, onProgress, onLog))
  of "logging/setLevel":
    return some(makeResponse(msg.id, newJObject()))
  else:
    return some(makeError(msg.id, JsonRpcMethodNotFound, "Method not found: " & msg.`method`))
