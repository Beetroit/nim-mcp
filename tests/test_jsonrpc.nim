import std/[json, options, unittest]
import nim_mcp

suite "jsonrpc":
  test "parse valid request with integer id":
    let msg = parseMessage("""{"jsonrpc":"2.0","id":42,"method":"tools/list","params":{}}""")
    check msg.jsonrpc == "2.0"
    check msg.id.kind == jridInt
    check msg.id.num == 42
    check msg.`method` == "tools/list"
    check msg.params.isSome
    check not msg.isNotification()

  test "parse valid request with string id":
    let msg = parseMessage("""{"jsonrpc":"2.0","id":"req-1","method":"ping"}""")
    check msg.id.kind == jridString
    check msg.id.str == "req-1"
    check msg.params.isNone
    check not msg.isNotification()

  test "parse notification without id":
    let msg = parseMessage("""{"jsonrpc":"2.0","method":"notifications/initialized"}""")
    check msg.isNotification()
    check msg.id.kind == jridNone

  test "parse notification with null id":
    let msg = parseMessage("""{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled","params":{"requestId":1}}""")
    check msg.isNotification()

  test "reject empty message":
    expect JsonRpcParseDefect:
      discard parseMessage("")

  test "reject malformed json":
    var code = 0
    try:
      discard parseMessage("{not-json")
    except JsonRpcParseDefect as e:
      code = e.code
    check code == JsonRpcParseError

  test "reject non-object json":
    expect JsonRpcParseDefect:
      discard parseMessage("[1,2,3]")

  test "reject wrong jsonrpc version":
    expect JsonRpcParseDefect:
      discard parseMessage("""{"jsonrpc":"1.0","id":1,"method":"ping"}""")

  test "reject missing or empty method":
    expect JsonRpcParseDefect:
      discard parseMessage("""{"jsonrpc":"2.0","id":1}""")
    expect JsonRpcParseDefect:
      discard parseMessage("""{"jsonrpc":"2.0","id":1,"method":""}""")

  test "reject invalid id type":
    expect JsonRpcParseDefect:
      discard parseMessage("""{"jsonrpc":"2.0","id":true,"method":"ping"}""")

  test "reject non-object/non-array params":
    expect JsonRpcParseDefect:
      discard parseMessage("""{"jsonrpc":"2.0","id":1,"method":"ping","params":"oops"}""")

  test "serialize success response":
    let resp = makeResponse(JsonRpcId(kind: jridInt, num: 7), %*{"ok": true})
    let parsed = parseJson($resp)
    check parsed["jsonrpc"].getStr() == "2.0"
    check parsed["id"].getInt() == 7
    check parsed["result"]["ok"].getBool() == true
    check not parsed.hasKey("error")

  test "serialize error response with optional data":
    let resp = makeError(
      JsonRpcId(kind: jridString, str: "e1"),
      JsonRpcInvalidParams,
      "bad param",
      some(%*{"field": "x"})
    )
    let parsed = parseJson($resp)
    check parsed["id"].getStr() == "e1"
    check parsed["error"]["code"].getInt() == JsonRpcInvalidParams
    check parsed["error"]["message"].getStr() == "bad param"
    check parsed["error"]["data"]["field"].getStr() == "x"
    check not parsed.hasKey("result")

  test "build progress and log notifications":
    let p = makeProgressNotification(%"tok-1", 50.0, some(100.0), "halfway")
    check p["method"].getStr() == "notifications/progress"
    check p["params"]["progressToken"].getStr() == "tok-1"
    check p["params"]["progress"].getFloat() == 50.0
    check p["params"]["total"].getFloat() == 100.0
    check p["params"]["message"].getStr() == "halfway"

    let l = makeLogNotification("warning", "disk low", "winuse")
    check l["method"].getStr() == "notifications/message"
    check l["params"]["level"].getStr() == "warning"
    check l["params"]["data"].getStr() == "disk low"
    check l["params"]["logger"].getStr() == "winuse"
