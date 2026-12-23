## Core types for the Model Context Protocol (MCP) server library.
## Targets MCP 2025-03-26 / 2025-06-18 Streamable HTTP and stdio transports.

import std/[json, options, sets]

const
  McpProtocolVersion* = "2025-06-18"
  McpSupportedVersions* = ["2025-06-18", "2025-03-26", "2024-11-05"]

  # Standard JSON-RPC 2.0 error codes
  JsonRpcParseError* = -32700
  JsonRpcInvalidRequest* = -32600
  JsonRpcMethodNotFound* = -32601
  JsonRpcInvalidParams* = -32602
  JsonRpcInternalError* = -32603

  # MCP application error codes
  McpUnauthorized* = -32001
  McpForbidden* = -32003
  McpRequestCancelled* = -32007

type
  JsonRpcIdKind* = enum
    jridNone
    jridString
    jridInt

  JsonRpcId* = object
    case kind*: JsonRpcIdKind
    of jridNone:
      discard
    of jridString:
      str*: string
    of jridInt:
      num*: int64

  JsonRpcMessage* = object
    jsonrpc*: string
    id*: JsonRpcId
    `method`*: string
    params*: Option[JsonNode]

  JsonRpcError* = object
    code*: int
    message*: string
    data*: Option[JsonNode]

  JsonRpcResponse* = object
    jsonrpc*: string
    id*: JsonRpcId
    hasResult*: bool
    result*: JsonNode
    error*: Option[JsonRpcError]

  McpContentKind* = enum
    mcText = "text"
    mcImage = "image"

  McpContent* = object
    case kind*: McpContentKind
    of mcText:
      text*: string
    of mcImage:
      data*: string       ## Base64-encoded image bytes
      mimeType*: string   ## e.g. "image/webp", "image/jpeg", "image/png"

  McpToolAnnotations* = object
    title*: Option[string]
    readOnlyHint*: Option[bool]
    destructiveHint*: Option[bool]
    idempotentHint*: Option[bool]
    openWorldHint*: Option[bool]

  McpToolResult* = object
    content*: seq[McpContent]
    isError*: bool

  McpToolDef* = object
    name*: string
    description*: string
    inputSchema*: JsonNode
    annotations*: Option[McpToolAnnotations]
    requiredScopes*: HashSet[string]
    category*: string
    tags*: seq[string]

  McpServerInfo* = object
    name*: string
    version*: string
    instructions*: string

  McpError* = object of CatchableError
    code*: int

  ProgressCallback* = proc(progress: float, total: Option[float], message: string) {.gcsafe, closure.}
  LogCallback* = proc(level: string, message: string) {.gcsafe, closure.}
  CancelCheck* = proc(): bool {.gcsafe, closure.}

  ToolFilterFn* = proc(def: McpToolDef, grantedScopes: HashSet[string]): bool {.gcsafe, closure.}

  McpRequestContext* = ref object
    requestId*: JsonRpcId
    sessionId*: string
    clientLabel*: string
    progressToken*: Option[JsonNode]
    grantedScopes*: HashSet[string]
    onProgress*: ProgressCallback
    onLog*: LogCallback
    isCancelledFn*: CancelCheck
    cancelledFlag*: bool

  McpToolHandler* = proc(ctx: McpRequestContext, args: JsonNode): McpToolResult {.gcsafe, closure.}
  McpNotificationHandler* = proc(methodName: string, params: JsonNode) {.gcsafe, closure.}

proc textContent*(text: string): McpContent =
  ## Create a text content block.
  McpContent(kind: mcText, text: text)

proc imageContent*(base64Data: string, mimeType: string): McpContent =
  ## Create a base64 image content block.
  McpContent(kind: mcImage, data: base64Data, mimeType: mimeType)

proc okResult*(content: seq[McpContent]): McpToolResult =
  ## Create a successful tool result.
  McpToolResult(content: content, isError: false)

proc okText*(text: string): McpToolResult =
  ## Create a successful single-text tool result.
  McpToolResult(content: @[textContent(text)], isError: false)

proc errorResult*(message: string): McpToolResult =
  ## Create a tool-level error result (isError: true).
  McpToolResult(content: @[textContent(message)], isError: true)

proc isNotification*(msg: JsonRpcMessage): bool =
  ## A JSON-RPC message without an id is a notification (no response expected).
  msg.id.kind == jridNone

proc isCancelled*(ctx: McpRequestContext): bool {.gcsafe.} =
  ## Return true if this request has been cancelled locally or by the client.
  if ctx.cancelledFlag:
    return true
  if ctx.isCancelledFn != nil:
    return ctx.isCancelledFn()
  return false

proc sendProgress*(ctx: McpRequestContext, progress: float, total: Option[float] = none(float), message: string = "") {.gcsafe.} =
  ## Emit an MCP notifications/progress event if the client supplied a progressToken.
  if ctx.progressToken.isSome and ctx.onProgress != nil:
    ctx.onProgress(progress, total, message)

proc sendLog*(ctx: McpRequestContext, level: string, message: string) {.gcsafe.} =
  ## Emit an MCP notifications/message log event when supported by the transport.
  if ctx.onLog != nil:
    ctx.onLog(level, message)

proc hasScope*(ctx: McpRequestContext, required: HashSet[string]): bool {.gcsafe.} =
  ## Return true if all required scopes are present (or wildcard "*" is granted).
  if required.len == 0:
    return true
  if "*" in ctx.grantedScopes:
    return true
  for scope in required:
    if scope notin ctx.grantedScopes:
      return false
  return true

proc negotiateProtocolVersion*(requested: string): string =
  ## Negotiate the MCP protocol version with the client, defaulting to the latest supported.
  for supported in McpSupportedVersions:
    if requested == supported:
      return supported
  return McpProtocolVersion

proc idToKey*(id: JsonRpcId): string =
  ## Return a deterministic string key for tracking in-flight request IDs.
  case id.kind
  of jridNone:
    ""
  of jridString:
    "s:" & id.str
  of jridInt:
    "i:" & $id.num

proc `==`*(a, b: JsonRpcId): bool =
  if a.kind != b.kind:
    return false
  case a.kind
  of jridNone: true
  of jridString: a.str == b.str
  of jridInt: a.num == b.num

proc toJson*(id: JsonRpcId): JsonNode =
  case id.kind
  of jridNone: newJNull()
  of jridString: %id.str
  of jridInt: %id.num

proc toJson*(content: McpContent): JsonNode =
  case content.kind
  of mcText:
    %*{
      "type": "text",
      "text": content.text
    }
  of mcImage:
    %*{
      "type": "image",
      "data": content.data,
      "mimeType": content.mimeType
    }

proc toJson*(ann: McpToolAnnotations): JsonNode =
  result = newJObject()
  if ann.title.isSome:
    result["title"] = %ann.title.get()
  if ann.readOnlyHint.isSome:
    result["readOnlyHint"] = %ann.readOnlyHint.get()
  if ann.destructiveHint.isSome:
    result["destructiveHint"] = %ann.destructiveHint.get()
  if ann.idempotentHint.isSome:
    result["idempotentHint"] = %ann.idempotentHint.get()
  if ann.openWorldHint.isSome:
    result["openWorldHint"] = %ann.openWorldHint.get()

proc toJson*(res: McpToolResult): JsonNode =
  var items = newJArray()
  for c in res.content:
    items.add(c.toJson())
  result = %*{
    "content": items,
    "isError": res.isError
  }

proc toJson*(tool: McpToolDef): JsonNode =
  result = %*{
    "name": tool.name,
    "description": tool.description,
    "inputSchema": (if tool.inputSchema != nil: tool.inputSchema else: %*{"type": "object"})
  }
  if tool.annotations.isSome:
    result["annotations"] = tool.annotations.get().toJson()
