## JSON-RPC 2.0 parsing, validation, and response serialization.

import std/[json, options]
import ./types

type
  JsonRpcParseDefect* = object of CatchableError
    code*: int

proc parseId*(node: JsonNode): JsonRpcId =
  ## Parse a JSON-RPC id (string or integer).
  case node.kind
  of JString:
    JsonRpcId(kind: jridString, str: node.getStr())
  of JInt:
    JsonRpcId(kind: jridInt, num: node.getInt())
  else:
    raise (ref JsonRpcParseDefect)(
      code: JsonRpcInvalidRequest,
      msg: "JSON-RPC 'id' must be a string or integer."
    )

proc parseMessage*(raw: string): JsonRpcMessage =
  ## Parse and validate a single JSON-RPC 2.0 request or notification.
  if raw.len == 0:
    raise (ref JsonRpcParseDefect)(
      code: JsonRpcInvalidRequest,
      msg: "Empty JSON-RPC message."
    )
  var parsed: JsonNode
  try:
    parsed = parseJson(raw)
  except JsonParsingError as e:
    raise (ref JsonRpcParseDefect)(
      code: JsonRpcParseError,
      msg: "Parse error: " & e.msg
    )

  if parsed.kind != JObject:
    raise (ref JsonRpcParseDefect)(
      code: JsonRpcInvalidRequest,
      msg: "JSON-RPC message must be a JSON object."
    )

  if not parsed.hasKey("jsonrpc") or parsed["jsonrpc"].kind != JString or
      parsed["jsonrpc"].getStr() != "2.0":
    raise (ref JsonRpcParseDefect)(
      code: JsonRpcInvalidRequest,
      msg: "JSON-RPC 'jsonrpc' field must be '2.0'."
    )

  if not parsed.hasKey("method") or parsed["method"].kind != JString or
      parsed["method"].getStr().len == 0:
    raise (ref JsonRpcParseDefect)(
      code: JsonRpcInvalidRequest,
      msg: "JSON-RPC 'method' must be a non-empty string."
    )

  result.jsonrpc = "2.0"
  result.`method` = parsed["method"].getStr()

  if parsed.hasKey("id") and parsed["id"].kind != JNull:
    result.id = parseId(parsed["id"])
  else:
    result.id = JsonRpcId(kind: jridNone)

  if parsed.hasKey("params"):
    if parsed["params"].kind notin {JObject, JArray}:
      raise (ref JsonRpcParseDefect)(
        code: JsonRpcInvalidRequest,
        msg: "JSON-RPC 'params' must be an object or array."
      )
    result.params = some(parsed["params"])
  else:
    result.params = none(JsonNode)

proc makeResponse*(id: JsonRpcId, payload: JsonNode): JsonRpcResponse =
  ## Build a success JSON-RPC 2.0 response.
  JsonRpcResponse(
    jsonrpc: "2.0",
    id: id,
    hasResult: true,
    result: payload,
    error: none(JsonRpcError)
  )

proc makeError*(
  id: JsonRpcId,
  code: int,
  message: string,
  data: Option[JsonNode] = none(JsonNode)
): JsonRpcResponse =
  ## Build an error JSON-RPC 2.0 response.
  JsonRpcResponse(
    jsonrpc: "2.0",
    id: id,
    hasResult: false,
    result: nil,
    error: some(JsonRpcError(code: code, message: message, data: data))
  )

proc toJson*(resp: JsonRpcResponse): JsonNode =
  ## Serialize a JSON-RPC 2.0 response to JsonNode.
  result = %*{
    "jsonrpc": resp.jsonrpc,
    "id": resp.id.toJson()
  }
  if resp.error.isSome:
    let err = resp.error.get()
    var errObj = %*{
      "code": err.code,
      "message": err.message
    }
    if err.data.isSome:
      errObj["data"] = err.data.get()
    result["error"] = errObj
  elif resp.hasResult:
    result["result"] = (if resp.result != nil: resp.result else: newJNull())

proc `$`*(resp: JsonRpcResponse): string =
  ## Serialize a JSON-RPC 2.0 response as compact JSON (single line for stdio/SSE).
  $resp.toJson()

proc makeNotification*(methodName: string, params: JsonNode = nil): JsonNode =
  ## Build a JSON-RPC 2.0 notification object.
  result = %*{
    "jsonrpc": "2.0",
    "method": methodName
  }
  if params != nil:
    result["params"] = params

proc makeProgressNotification*(
  progressToken: JsonNode,
  progress: float,
  total: Option[float] = none(float),
  message: string = ""
): JsonNode =
  ## Build an MCP notifications/progress JSON-RPC notification.
  var params = %*{
    "progressToken": progressToken,
    "progress": progress
  }
  if total.isSome:
    params["total"] = %total.get()
  if message.len > 0:
    params["message"] = %message
  makeNotification("notifications/progress", params)

proc makeLogNotification*(level: string, message: string, logger: string = ""): JsonNode =
  ## Build an MCP notifications/message JSON-RPC log notification.
  var params = %*{
    "level": level,
    "data": message
  }
  if logger.len > 0:
    params["logger"] = %logger
  makeNotification("notifications/message", params)
