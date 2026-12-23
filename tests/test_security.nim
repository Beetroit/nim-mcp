import std/[options, sets, unittest]
import nim_mcp

suite "security":
  test "constant time comparison":
    check constantTimeEquals("secret123", "secret123")
    check not constantTimeEquals("secret123", "secret124")
    check not constantTimeEquals("secret", "secret123")
    check not constantTimeEquals("", "a")
    check constantTimeEquals("", "")

  test "CSPRNG token generation":
    let t1 = generateToken(32)
    let t2 = generateToken(32)
    check t1.len == 64
    check t2.len == 64
    check t1 != t2

  test "wildcard matcher":
    check wildcardMatch("*.devtunnels.ms:*", "abc-8765.uks1.devtunnels.ms:443")
    check wildcardMatch("127.0.0.1:*", "127.0.0.1:8765")
    check wildcardMatch("localhost", "LOCALHOST")
    check not wildcardMatch("*.devtunnels.ms", "evil.example.com")
    check not wildcardMatch("127.0.0.1", "127.0.0.2")

  test "host and origin validation blocks DNS rebinding":
    let hosts = @["127.0.0.1:*", "localhost:*", "*.ts.net:*", "*.ts.net"]
    check isHostAllowed("127.0.0.1:8765", hosts)
    check isHostAllowed("my-pc.tailnet.ts.net", hosts)
    check isHostAllowed("my-pc.tailnet.ts.net:8765", hosts)
    check not isHostAllowed("", hosts)
    check not isHostAllowed("evil.example.com", hosts)

    check isOriginAllowed("", hosts)
    check isOriginAllowed("http://localhost:3000", hosts)
    check isOriginAllowed("https://my-pc.tailnet.ts.net", hosts)
    check not isOriginAllowed("https://evil.example.com", hosts)
    check not isOriginAllowed("ftp://localhost:21", hosts)
    check not isOriginAllowed("null", hosts)
    check not isOriginAllowed("http://user@localhost:8765", hosts)

  test "auth rate limiter blocks repeated failures and resets on clear":
    let rl = newAuthRateLimiter(maxFailures = 3, windowSeconds = 30.0)
    defer: rl.close()
    check rl.checkAllowed("10.0.0.1").allowed
    rl.recordFailure("10.0.0.1")
    rl.recordFailure("10.0.0.1")
    check rl.checkAllowed("10.0.0.1").allowed
    rl.recordFailure("10.0.0.1")
    let blocked = rl.checkAllowed("10.0.0.1")
    check not blocked.allowed
    check blocked.retryAfterSec >= 1
    rl.clearIp("10.0.0.1")
    check rl.checkAllowed("10.0.0.1").allowed

  test "ip allowlist":
    check isIpAllowed("192.168.1.5", @[])
    check isIpAllowed("100.64.10.20", @["127.0.0.1", "100.*"])
    check not isIpAllowed("203.0.113.9", @["127.0.0.1", "100.*"])

  test "extract bearer token case-insensitively":
    check extractBearerToken("Bearer my-token").get() == "my-token"
    check extractBearerToken("bearer   padded-token  ").get() == "padded-token"
    check extractBearerToken("Basic abc").isNone
    check extractBearerToken("Bearer   ").isNone
    check extractBearerToken("").isNone

  test "scoped token authentication":
    var cfg = newDefaultSecurityConfig(requireAuth = true)
    cfg.tokens.add(ScopedToken(label: "reader", token: "tok-read", scopes: toHashSet(["read"])))
    cfg.tokens.add(ScopedToken(label: "admin", token: "tok-admin", scopes: toHashSet(["*"])))

    let missing = cfg.authenticate("")
    check not missing.ok
    check missing.statusCode == 401

    let wrong = cfg.authenticate("Bearer nope")
    check not wrong.ok
    check wrong.statusCode == 401

    let reader = cfg.authenticate("Bearer tok-read")
    check reader.ok
    check reader.label == "reader"
    check "read" in reader.scopes
    check "system" notin reader.scopes

    let admin = cfg.authenticate("Bearer tok-admin")
    check admin.ok
    check admin.label == "admin"
    check "*" in admin.scopes

  test "loopback check":
    check isLoopbackHost("127.0.0.1")
    check isLoopbackHost("localhost")
    check isLoopbackHost("::1")
    check not isLoopbackHost("0.0.0.0")
    check not isLoopbackHost("100.64.0.1")
