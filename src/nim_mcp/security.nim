## Security primitives for remote MCP transports:
## constant-time token comparison, CSPRNG tokens, wildcard Host/Origin checks,
## and scoped Bearer authentication. Zero regex / PCRE dependencies.

import std/[options, sets, strutils, sysrand, uri]

const
  DefaultAllowedHosts* = @[
    "127.0.0.1",
    "127.0.0.1:*",
    "localhost",
    "localhost:*",
    "[::1]",
    "[::1]:*"
  ]

type
  ScopedToken* = object
    label*: string
    token*: string
    scopes*: HashSet[string]

  AuthResult* = object
    ok*: bool
    statusCode*: int
    error*: string
    label*: string
    scopes*: HashSet[string]

  SecurityConfig* = object
    allowedHosts*: seq[string]
    allowedIps*: seq[string]       ## Empty = allow any IP that passes Host/Origin/Auth
    tokens*: seq[ScopedToken]      ## Empty + requireAuth=false = unauthenticated loopback
    requireAuth*: bool

proc constantTimeEquals*(a, b: string): bool {.gcsafe.} =
  ## Compare two strings without leaking prefix match length via timing.
  let maxLen = max(a.len, b.len)
  var diff = a.len xor b.len
  for i in 0 ..< maxLen:
    let ca = if i < a.len: ord(a[i]) else: 0
    let cb = if i < b.len: ord(b[i]) else: 0
    diff = diff or (ca xor cb)
  return diff == 0

proc generateToken*(byteCount: int = 32): string =
  ## Generate a URL-safe hex token from the OS CSPRNG (BCryptGenRandom on Windows).
  var raw = newSeq[byte](max(16, byteCount))
  if not urandom(raw):
    raise newException(OSError, "OS CSPRNG failed to generate random bytes.")
  const hexChars = "0123456789abcdef"
  result = newString(raw.len * 2)
  for i, b in raw:
    result[i * 2] = hexChars[(b shr 4) and 0x0F]
    result[i * 2 + 1] = hexChars[b and 0x0F]

proc wildcardMatch*(pattern, value: string): bool {.gcsafe.} =
  ## Simple case-insensitive glob matcher supporting '*' only (no regex engine).
  let p = pattern.strip().toLowerAscii()
  let v = value.strip().toLowerAscii()
  var pi = 0
  var vi = 0
  var starIdx = -1
  var matchIdx = 0

  while vi < v.len:
    if pi < p.len and p[pi] == v[vi]:
      inc pi
      inc vi
    elif pi < p.len and p[pi] == '*':
      starIdx = pi
      matchIdx = vi
      inc pi
    elif starIdx != -1:
      pi = starIdx + 1
      inc matchIdx
      vi = matchIdx
    else:
      return false

  while pi < p.len and p[pi] == '*':
    inc pi
  return pi == p.len

proc isLoopbackHost*(host: string): bool {.gcsafe.} =
  ## Return true if host binds strictly to loopback.
  let h = host.strip().toLowerAscii()
  h in ["127.0.0.1", "localhost", "::1", "[::1]"]

proc isHostAllowed*(hostHeader: string, allowedHosts: openArray[string]): bool {.gcsafe.} =
  ## Validate the HTTP Host header against wildcard patterns (DNS rebinding guard).
  let h = hostHeader.strip().toLowerAscii()
  if h.len == 0:
    return false
  for pattern in allowedHosts:
    if wildcardMatch(pattern, h):
      return true
  return false

proc isOriginAllowed*(originHeader: string, allowedHosts: openArray[string]): bool {.gcsafe.} =
  ## Validate the HTTP Origin header by extracting scheme + netloc and checking allowedHosts.
  let o = originHeader.strip()
  if o.len == 0:
    return true
  let parsed = parseUri(o)
  let scheme = parsed.scheme.toLowerAscii()
  if scheme != "http" and scheme != "https":
    return false
  if parsed.hostname.len == 0:
    return false
  let hostPort =
    if parsed.port.len > 0:
      if ':' in parsed.hostname: "[" & parsed.hostname & "]:" & parsed.port
      else: parsed.hostname & ":" & parsed.port
    else:
      if ':' in parsed.hostname: "[" & parsed.hostname & "]"
      else: parsed.hostname
  return isHostAllowed(hostPort, allowedHosts)

proc isIpAllowed*(remoteIp: string, allowedIps: openArray[string]): bool {.gcsafe.} =
  ## Check client IP against optional allowlist (supports exact or wildcard e.g. "100.*").
  if allowedIps.len == 0:
    return true
  let ip = remoteIp.strip()
  for pattern in allowedIps:
    if wildcardMatch(pattern, ip):
      return true
  return false

proc extractBearerToken*(authHeader: string): Option[string] {.gcsafe.} =
  ## Parse 'Authorization: Bearer <token>' case-insensitively on the scheme.
  let trimmed = authHeader.strip()
  if trimmed.len < 8:
    return none(string)
  let spaceIdx = trimmed.find(' ')
  if spaceIdx <= 0:
    return none(string)
  let scheme = trimmed[0 ..< spaceIdx].toLowerAscii()
  if scheme != "bearer":
    return none(string)
  let token = trimmed[spaceIdx + 1 .. ^1].strip()
  if token.len == 0:
    return none(string)
  return some(token)

proc newDefaultSecurityConfig*(
  requireAuth: bool = true,
  allowedHosts: seq[string] = DefaultAllowedHosts,
  tokens: seq[ScopedToken] = @[],
  allowedIps: seq[string] = @[]
): SecurityConfig =
  SecurityConfig(
    allowedHosts: allowedHosts,
    allowedIps: allowedIps,
    tokens: tokens,
    requireAuth: requireAuth
  )

proc addFullAccessToken*(cfg: var SecurityConfig, token: string, label: string = "owner") =
  ## Add a token granted all capability scopes ("*").
  cfg.tokens.add(ScopedToken(label: label, token: token, scopes: toHashSet(["*"])))

proc authenticate*(cfg: SecurityConfig, authHeader: string): AuthResult {.gcsafe.} =
  ## Authenticate an incoming request's Authorization header against configured tokens.
  if not cfg.requireAuth and cfg.tokens.len == 0:
    return AuthResult(
      ok: true,
      statusCode: 200,
      label: "unauthenticated",
      scopes: toHashSet(["*"])
    )

  let tokenOpt = extractBearerToken(authHeader)
  if tokenOpt.isNone:
    return AuthResult(
      ok: false,
      statusCode: 401,
      error: "Unauthorized: valid Bearer token required."
    )

  let presented = tokenOpt.get()
  var matched = false
  var matchedLabel = ""
  var matchedScopes: HashSet[string]
  # Always scan every token so timing does not depend on index position.
  for entry in cfg.tokens:
    if constantTimeEquals(presented, entry.token):
      matched = true
      matchedLabel = entry.label
      matchedScopes = entry.scopes

  if not matched:
    return AuthResult(
      ok: false,
      statusCode: 401,
      error: "Unauthorized: invalid Bearer token."
    )

  return AuthResult(
    ok: true,
    statusCode: 200,
    label: matchedLabel,
    scopes: matchedScopes
  )
