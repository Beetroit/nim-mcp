## Clean, thread-safe stdio transport for MCP servers.
## - Never prints diagnostics to stdout (stderr only).
## - Protects every stdout write with a lock and flushes immediately.
## - Routes client notifications (including initialized and cancelled).

import std/[json, locks, options, sets, strutils]
import ./[jsonrpc, server, types]

type
  LineWriter* = proc(line: string) {.gcsafe, closure.}

  StdioTransport* = ref object
    writeLock: Lock
    writer: LineWriter
    grantedScopes: HashSet[string]
    maxLineBytes*: int

proc makeFileWriter(output: File): LineWriter =
  return proc(line: string) {.gcsafe.} =
    output.writeLine(line)
    output.flushFile()

proc newStdioTransport*(
  output: File = stdout,
  grantedScopes: openArray[string] = ["*"],
  maxLineBytes: int = 16 * 1024 * 1024
): StdioTransport =
  ## Create a stdio transport writing strictly single-line JSON-RPC frames to `output`.
  result = StdioTransport(
    writer: makeFileWriter(output),
    grantedScopes: toHashSet(grantedScopes),
    maxLineBytes: maxLineBytes
  )
  initLock(result.writeLock)

proc newCustomStdioTransport*(
  writer: LineWriter,
  grantedScopes: openArray[string] = ["*"],
  maxLineBytes: int = 16 * 1024 * 1024
): StdioTransport =
  ## Create a stdio transport backed by a custom line writer (useful for tests/pipes).
  doAssert writer != nil, "LineWriter must not be nil."
  result = StdioTransport(
    writer: writer,
    grantedScopes: toHashSet(grantedScopes),
    maxLineBytes: maxLineBytes
  )
  initLock(result.writeLock)

proc sendLine*(transport: StdioTransport, line: string) {.gcsafe.} =
  ## Atomically write one JSON-RPC line and flush.
  {.gcsafe.}:
    withLock transport.writeLock:
      transport.writer(line)

proc processLine*(transport: StdioTransport, server: McpServer, rawLine: string) {.gcsafe.} =
  ## Parse and dispatch one JSON-RPC line, emitting progress/log/response frames to the writer.
  if transport.maxLineBytes > 0 and rawLine.len > transport.maxLineBytes:
    transport.sendLine($makeError(JsonRpcId(kind: jridNone), JsonRpcInvalidRequest, "Request exceeds maxLineBytes limit."))
    return
  let line = rawLine.strip(chars = {'\r', '\n', ' ', '\t'})
  if line.len == 0:
    return

  var msg: JsonRpcMessage
  try:
    msg = parseMessage(line)
  except JsonRpcParseDefect as e:
    transport.sendLine($makeError(JsonRpcId(kind: jridNone), e.code, e.msg))
    return

  let progressToken =
    if msg.params.isSome and msg.params.get().kind == JObject and
        msg.params.get().hasKey("_meta") and msg.params.get()["_meta"].kind == JObject and
        msg.params.get()["_meta"].hasKey("progressToken"):
      some(msg.params.get()["_meta"]["progressToken"])
    else:
      none(JsonNode)

  let onProgress: ProgressCallback =
    proc(progress: float, total: Option[float], message: string) {.gcsafe.} =
      if progressToken.isSome:
        transport.sendLine($makeProgressNotification(progressToken.get(), progress, total, message))

  let onLog: LogCallback =
    proc(level: string, message: string) {.gcsafe.} =
      transport.sendLine($makeLogNotification(level, message, server.info.name))

  let respOpt = server.handleRequest(
    msg,
    grantedScopes = transport.grantedScopes,
    sessionId = "stdio",
    clientLabel = "stdio",
    onProgress = onProgress,
    onLog = onLog
  )
  if respOpt.isSome:
    transport.sendLine($respOpt.get())

proc serve*(transport: StdioTransport, server: McpServer, input: File = stdin) =
  ## Read JSON-RPC lines from `input` until EOF and dispatch synchronously.
  var line = ""
  while true:
    try:
      if not input.readLine(line):
        break
      transport.processLine(server, line)
    except EOFError:
      break
    except IOError as e:
      stderr.writeLine("[nim-mcp] stdio IO error: " & e.msg)
      stderr.flushFile()
      break
