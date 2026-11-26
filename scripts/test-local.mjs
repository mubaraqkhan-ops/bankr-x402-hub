import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mock } from "node:test";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { readFile } from "node:fs/promises";
import Ajv from "ajv";
import addFormats from "ajv-formats";
import { auditGuard, RATE_LIMIT, WINDOW_MS } from "../x402/_shared/auditGuard.ts";

const config = JSON.parse(await readFile(new URL("../bankr.x402.json", import.meta.url), "utf8"));
const ajv = new Ajv({ allErrors: true, allowUnionTypes: true });
addFormats(ajv);
const validators = Object.fromEntries(Object.entries(config.services).map(([name, service]) => [name, ajv.compile(service.schema.output)]));
const oldHeader = process.env.TRUSTED_CLIENT_IP_HEADER;
const oldKey = process.env.MINDCARE_INTERNAL_KEY;
const oldRpc = process.env.BASE_RPC_URL;
process.env.TRUSTED_CLIENT_IP_HEADER = "x-audit-test-ip";
process.env.MINDCARE_INTERNAL_KEY = "local-test-secret";
delete process.env.BASE_RPC_URL;

const target = `0x${"11".repeat(20)}`;
const token = `0x${"22".repeat(20)}`;
const position = { symbol: "BTCUSDT", side: "LONG", accountEquityUsd: 1000, leverage: 5 };
const requests = [];
const diagnostics = [];
let mode = {};
let count = 0;
let sequence = 0;
const staged = process.argv.includes("--staged");
const handlers = Object.fromEntries(await Promise.all(
  ["preflight-base", "clean-read", "position-guard"].map(async (name) => {
    const path = `${staged ? "../.bankr-deploy" : ".."}/x402/${name}/index.ts`;
    return [name, (await import(path)).default];
  }),
));
const valid = { "preflight-base": { to: target }, "clean-read": { url: "https://example.com/article" }, "position-guard": position };
const leak = /(?:\b(?:10|127)\.\d+\.\d+\.\d+|\b192\.168\.\d+\.\d+|\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\b0\.0\.0\.0\b|169\.254\.169\.254|(?:TypeError|SyntaxError|Error):|\bat\s+\S+\s+\([^)]*:\d+:\d+\)|\b[A-Za-z]:\\|\/(?:home|Users|etc|tmp|var|root|workspace)\/|X-Powered-By|nginx\/\d|express\/\d|local-test-secret|\[::1\])/i;

mock.method(console, "error", (...args) => diagnostics.push(args.join(" ")));
mock.method(dns, "lookup", async (host) => {
  if (host === "dns-failure.example.com") throw new Error("private diagnostic");
  if (host === "private.example.com") return [{ address: "10.0.0.1", family: 4 }];
  if (host === "mixed.example.com") return [{ address: "8.8.8.8", family: 4 }, { address: "127.0.0.1", family: 4 }];
  return [{ address: "93.184.215.14", family: 4 }];
});

function route(url, options, body) {
  if (url.hostname === "api.mindcare.agency") {
    assert.equal(options.headers["X-Internal-Key"], "local-test-secret");
    assert.equal(JSON.parse(body).pair, "BTCUSDT");
    return mode.oracleOk ? { body: { target_pair: "BTCUSDT" } } : { status: 402, body: { error: "payment required" } };
  }
  if (url.hostname === "mainnet.base.org" || url.hostname === "rpc.example.com") {
    const rpc = JSON.parse(body);
    if (mode.rpcFailure) return { status: 503, body: "Error: secret C:\\Users\\operator\\secret 127.0.0.1 nginx/1.2" };
    if (rpc.method === "eth_chainId") return { body: { jsonrpc: "2.0", id: 1, result: mode.chain ?? "0x2105" } };
    if (rpc.method === "eth_getCode") return { body: { jsonrpc: "2.0", id: 1, result: rpc.params[0] === token ? mode.tokenCode ?? "0x6000" : mode.code ?? "0x6000" } };
    assert.equal(rpc.method, "eth_call");
    assert.equal(rpc.params[0].to, target);
    assert.equal(rpc.params[0].value, "0x0");
    return { body: { jsonrpc: "2.0", id: 1, ...(mode.simError ? { error: mode.simError } : { result: "0x" }) } };
  }
  if (url.hostname === "fapi.binance.com") {
    if (mode.binanceFailure) return { status: 451, body: "nginx/1.2 private C:\\Users\\operator" };
    if (mode.unsupported) return { status: 400, body: { code: -1121 } };
    const common = { symbol: "BTCUSDT" };
    return { body: url.pathname.endsWith("premiumIndex")
      ? { ...common, markPrice: mode.mark ?? "100", lastFundingRate: mode.funding ?? "0.0001", time: Date.now() - (mode.stale ? 600_000 : 0) }
      : { ...common, highPrice: mode.high ?? "102", lowPrice: mode.low ?? "98", closeTime: Date.now() } };
  }
  assert.ok(["example.com", "93.184.215.14"].includes(url.hostname), `Unexpected network target ${url.hostname}`);
  if (mode.redirect) return { status: 302, headers: { location: mode.redirect }, body: "" };
  if (mode.pageFailure) return { status: 503, body: "Error: stack C:\\Users\\private 10.1.1.1" };
  if (mode.badJson) return { body: "{" };
  const html = `<html><head><title>Test &amp; title</title><meta name="description" content="Useful description"></head>
    <body><nav>NOISY_NAV</nav><main><h1>Hello</h1><p>${mode.content ?? "Useful &amp; readable content."}</p>
    <a href="/reference">Reference</a><a href="javascript:alert(1)">Unsafe</a>
    <script>SECRET_SCRIPT</script><style>SECRET_STYLE</style><aside>NOISY_ASIDE</aside><footer>NOISY_FOOTER</footer></main></body></html>`;
  return { headers: { "content-type": mode.contentType ?? "text/html; charset=utf-8", server: "nginx/1.2", "x-powered-by": "Express" }, body: mode.huge ? "x".repeat(2_097_153) : mode.html ?? html };
}

function fakeRequest(url, options, onResponse) {
  const req = new EventEmitter();
  req.end = (body) => {
    queueMicrotask(() => {
      try {
        assert.equal(options.agent, false);
        assert.equal(options.family, 4);
        assert.equal(options.headers["Accept-Encoding"], "identity");
        options.lookup(url.hostname, {}, (error, address) => {
          assert.equal(error, null);
          assert.equal(address, "93.184.215.14");
        });
        requests.push({ url: url.href, body, options });
        if (mode.hang) {
          options.signal.addEventListener("abort", () => req.emit("error", new Error("transport timeout")), { once: true });
          return;
        }
        const fixture = route(url, options, body);
        const res = new EventEmitter();
        res.statusCode = fixture.status ?? 200;
        res.headers = fixture.headers ?? { "content-type": "application/json" };
        let destroyed = false;
        res.destroy = (error) => { destroyed = true; res.emit("error", error); };
        onResponse(res);
        res.emit("data", Buffer.from(typeof fixture.body === "string" ? fixture.body : JSON.stringify(fixture.body)));
        if (!destroyed) res.emit("end");
      } catch (error) {
        req.emit("error", error);
      }
    });
  };
  return req;
}
mock.method(http, "request", fakeRequest);
mock.method(https, "request", fakeRequest);

function request(name, body = valid[name], options = {}) {
  sequence++;
  const method = options.method ?? "POST";
  const headers = {
    "content-type": "application/json",
    origin: "https://unregistered-origin.example",
    "x-audit-test-ip": options.ip ?? `8.8.${Math.floor(sequence / 250)}.${sequence % 250 + 1}`,
    ...options.headers,
  };
  return new Request(`https://local-audit.example/${name}${options.query ?? ""}`, {
    method, headers, ...(!["GET", "HEAD"].includes(method) ? { body: options.raw ?? JSON.stringify(body) } : {}),
  });
}

async function check(name, expected, body = valid[name], options = {}, handler = handlers[name]) {
  const req = request(name, body, options);
  const response = await handler(req);
  assert.ok(response instanceof Response);
  assert.equal(response.status, expected, `${name}: unexpected status`);
  const id = response.headers.get("x-request-id");
  assert.match(id ?? "", /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  for (const header of ["ratelimit-limit", "ratelimit-remaining", "ratelimit-reset"]) {
    assert.match(response.headers.get(header) ?? "", /^\d+$/);
  }
  assert.equal(response.headers.get("access-control-allow-origin"), "*");
  assert.equal(response.headers.get("access-control-allow-credentials"), null);
  assert.equal(response.headers.get("server"), null);
  assert.equal(response.headers.get("x-powered-by"), null);
  const raw = await response.text();
  assert.doesNotMatch(raw + JSON.stringify([...response.headers]), leak);
  let data;
  if (expected === 204) {
    assert.equal(raw, "");
  } else {
    data = JSON.parse(raw);
    assert.equal(data.requestId, id);
    if (expected === 200) {
      const validate = validators[name];
      assert.ok(validate(data), JSON.stringify(validate.errors));
    } else {
      assert.deepEqual(Object.keys(data).sort(), ["error", "requestId"]);
    }
  }
  if (expected === 429) {
    assert.ok(Number(response.headers.get("retry-after")) > 0);
    assert.equal(response.headers.get("ratelimit-remaining"), "0");
  }
  count++;
  return data;
}

try {
  for (const name of Object.keys(handlers)) {
    await check(name, 200);
    await check(name, 400, {});
    await check(name, 400, {}, { raw: "{" });
    await check(name, 400, {}, { raw: "null" });
    await check(name, 400, {}, { raw: "[]" });
    await check(name, 400, {}, { headers: { "content-type": "text/plain" } });
    await check(name, 400, { ...valid[name], unexpected: "field" });
    await check(name, 400, {}, { raw: `"${"x".repeat(33_000)}"` });
    await check(name, 405, {}, { method: "PUT" });
    await check(name, 204, {}, { method: "OPTIONS" });
    const uuid = "12345678-1234-4123-8123-123456789abc";
    assert.equal((await check(name, 200, valid[name], { headers: { "x-request-id": uuid } })).requestId, uuid);
    assert.notEqual((await check(name, 200, valid[name], { headers: { "x-request-id": "127.0.0.1" } })).requestId, "127.0.0.1");
    for (let i = 0; i < RATE_LIMIT; i++) await check(name, 405, {}, { method: "PUT", ip: "8.9.9.9" });
    await check(name, 429, {}, { ip: "8.9.9.9" });
    await check(name, 429, {}, { method: "OPTIONS", ip: "8.9.9.9" });
  }
  await check("preflight-base", 405, {}, { method: "GET" });
  await check("position-guard", 405, {}, { method: "GET" });
  for (const body of [
    { to: "0xBAD" }, { to: target, calldata: "0x0" }, { to: target, calldata: "0xZZ" },
    { to: target, tokenAddress: null }, { to: target, valueWei: "-1" }, { to: target, valueWei: null },
    { to: target, valueWei: (1n << 256n).toString() }, { to: target, rpcUrl: null },
    { to: target, calldata: "0x095ea7b3" }, { to: target, rpcUrl: "http://example.com" },
    { to: target, rpcUrl: "https://127.0.0.1" },
  ]) await check("preflight-base", 400, body);
  for (const selector of ["095ea7b3", "39509351", "d505accf"]) {
    const word = target.slice(2).padStart(64, "0");
    const words = selector === "d505accf"
      ? [word, word, "f".repeat(64), "0".repeat(64), "1b".padStart(64, "0"), "0".repeat(64), "0".repeat(64)]
      : [word, "f".repeat(64)];
    const result = await check("preflight-base", 200, { to: target, calldata: `0x${selector}${words.join("")}` });
    assert.equal(result.unlimitedApproval, true);
    assert.equal(result.simulationOk, true);
    assert.equal(result.verdict, "WARN");
  }
  mode = { code: "0x638456cb5963f9f92be463ffecf51663bc337182632e5bb6ff6340c10f19633659cfe6634f1ef286" };
  assert.equal((await check("preflight-base", 200)).adminFlags.length, 8);
  mode = { code: "0x638456cb" };
  assert.equal((await check("preflight-base", 200)).adminFlags.length, 0);
  mode = { code: "0x" };
  assert.equal((await check("preflight-base", 200)).isContract, false);
  mode = { tokenCode: "0x" };
  assert.equal((await check("preflight-base", 200, { to: target, tokenAddress: token })).verdict, "BLOCK");
  mode = { simError: { code: 3, message: "Error: leaked 127.0.0.1 C:\\Users\\secret" } };
  assert.equal((await check("preflight-base", 200, { to: target, calldata: "0x12345678" })).verdict, "BLOCK");
  mode = { simError: { code: -32005, message: "provider overloaded" } };
  await check("preflight-base", 502, { to: target, calldata: "0x12345678" });
  mode = { rpcFailure: true };
  await check("preflight-base", 502);
  mode = { chain: "0x14a34" };
  await check("preflight-base", 502);
  mode = { code: "not hex" };
  await check("preflight-base", 502);
  mode = {};
  const beforeSsrf = requests.length;
  for (const url of [
    "http://localhost", "http://a.localhost", "http://127.0.0.1", "http://0.0.0.0",
    "http://169.254.169.254", "http://[::1]", "http://[::ffff:127.0.0.1]",
    "http://10.1.1.1", "http://172.16.0.1", "http://172.31.0.1", "http://192.168.1.1",
    "http://2130706433", "http://0x7f000001", "http://0177.0.0.1", "file:///etc/passwd",
    "http://user:password@example.com", "http://example.com:8080", "http://100.64.0.1",
    "http://[fc00::1]", "http://[fe80::1]", "http://192.0.2.1", "http://198.18.0.1",
    "http://private.example.com", "http://mixed.example.com",
  ]) await check("clean-read", 400, { url });
  assert.equal(requests.length, beforeSsrf, "SSRF must fail before making HTTP requests");
  await check("clean-read", 400, { url: "https://example.com", maxChars: "100" });
  for (const maxChars of [0, -1, 50001, 1.5, null]) await check("clean-read", 400, { url: "https://example.com", maxChars });
  for (const query of ["?url=https://example.com&maxChars=abc", "?url=https://example.com&maxChars=", "?url=https://example.com&url=https://example.com", "?other=1"]) {
    await check("clean-read", 400, {}, { method: "GET", query });
  }
  const read = await check("clean-read", 200, {}, { method: "GET", query: "?url=https://example.com/article&maxChars=20" });
  assert.equal(read.cleanChars, 20);
  assert.equal(read.markdown.length, 20);
  assert.equal(read.truncated, true);
  const full = await check("clean-read", 200);
  assert.equal(full.title, "Test & title");
  assert.equal(full.description, "Useful description");
  assert.match(full.markdown, /# Hello/);
  assert.match(full.markdown, /https:\/\/example.com\/reference/);
  assert.doesNotMatch(full.markdown, /NOISY|SECRET|javascript:/);
  assert.equal(full.url, "https://example.com/article");
  assert.equal(full.cleanChars, full.markdown.length);
  mode = { html: "<h1>Fragment</h1><p>Useful fragment</p>" };
  assert.match((await check("clean-read", 200)).markdown, /# Fragment/);
  mode = { contentType: "text/plain", html: "Plain text content" };
  assert.equal((await check("clean-read", 200)).markdown, "Plain text content");
  mode = { content: "Error: secret\n at fn (C:\\Users\\operator\\app.js:1:2) 10.1.1.1 /etc/passwd nginx/1.2 [::1]\nX-Powered-By: Express" };
  const scrubbed = await check("clean-read", 200);
  assert.equal(scrubbed.cleanChars, scrubbed.markdown.length);
  mode = { redirect: "http://169.254.169.254" };
  await check("clean-read", 400);
  mode = { redirect: "http://private.example.com" };
  await check("clean-read", 400);
  mode = { redirect: "https://example.com/loop" };
  await check("clean-read", 502);
  mode = { pageFailure: true };
  await check("clean-read", 502);
  mode = { contentType: "application/octet-stream" };
  await check("clean-read", 502);
  mode = { huge: true };
  await check("clean-read", 502);
  mode = {};
  await check("clean-read", 502, { url: "https://dns-failure.example.com" });
  mode = { hang: true };
  const start = Date.now();
  const keepAlive = setTimeout(() => {}, 10_000);
  try {
    await check("clean-read", 502);
    assert.ok(Date.now() - start >= 7900 && Date.now() - start < 9500, "Reader must enforce its eight-second timeout");
  } finally {
    clearTimeout(keepAlive);
  }
  mode = {};

  for (const patch of [
    { symbol: "btc" }, { side: "BUY" }, { accountEquityUsd: 0 }, { accountEquityUsd: "1000" },
    { leverage: 0 }, { leverage: 101 }, { leverage: null }, { maxRiskPct: 0 }, { stopLossPct: 0 },
    { stopLossPct: 51 }, { maxRiskPct: 101 },
  ]) await check("position-guard", 400, { ...position, ...patch });
  const normal = await check("position-guard", 200);
  assert.equal(normal.verdict, "ALLOW");
  assert.equal(normal.maxSafePositionUsd, 500);
  assert.equal(normal.recommendedLeverage, 21);
  assert.equal(normal.liquidationBufferPct, 19.4);
  assert.match(normal.reasons[0], /fallback/);
  mode = { oracleOk: true };
  assert.match((await check("position-guard", 200)).reasons[0], /published schema/);
  mode = { funding: "0.001" };
  const funding = await check("position-guard", 200);
  assert.equal(funding.fundingSkewWarning, true);
  assert.equal(funding.verdict, "REDUCE_SIZE");
  assert.equal((await check("position-guard", 200, { ...position, side: "SHORT" })).fundingSkewWarning, false);
  mode = { funding: "-0.001" };
  assert.equal((await check("position-guard", 200, { ...position, side: "SHORT" })).fundingSkewWarning, true);
  mode = { high: "108", low: "98" };
  assert.equal((await check("position-guard", 200)).volatilityRegime, "HIGH");
  mode = { high: "117", low: "98" };
  const blocked = await check("position-guard", 200);
  assert.equal(blocked.verdict, "BLOCK");
  assert.equal(blocked.maxSafePositionUsd, 0);
  mode = {};
  assert.equal((await check("position-guard", 200, { ...position, leverage: 100 })).verdict, "BLOCK");
  assert.equal((await check("position-guard", 200, { ...position, leverage: 25 })).verdict, "REDUCE_SIZE");
  assert.equal((await check("position-guard", 200, { ...position, stopLossPct: 4 })).maxSafePositionUsd, 250);
  mode = { stale: true };
  await check("position-guard", 502);
  mode = { mark: "not-a-number" };
  await check("position-guard", 502);
  mode = { high: "90", low: "100" };
  await check("position-guard", 502);
  mode = { binanceFailure: true };
  await check("position-guard", 502);
  mode = { unsupported: true };
  await check("position-guard", 400);
  mode = {};
  const exploding = auditGuard(["POST"], async () => { throw new Error("C:\\Users\\private 127.0.0.1"); });
  await check("clean-read", 502, valid["clean-read"], {}, exploding);

  const realNow = Date.now;
  let clock = realNow();
  mock.method(Date, "now", () => clock);
  const windowed = auditGuard(["POST"], async () => ({}));
  for (let i = 0; i < RATE_LIMIT; i++) await check("clean-read", 405, {}, { method: "PUT", ip: "9.9.9.9" }, windowed);
  clock += WINDOW_MS - 1;
  await check("clean-read", 429, {}, { method: "PUT", ip: "9.9.9.9" }, windowed);
  clock++;
  await check("clean-read", 405, {}, { method: "PUT", ip: "9.9.9.9" }, windowed);
  const sliding = auditGuard(["POST"], async () => ({}));
  for (let i = 0; i < RATE_LIMIT / 2; i++) await check("clean-read", 405, {}, { method: "PUT", ip: "9.9.9.8" }, sliding);
  clock += WINDOW_MS / 2;
  for (let i = 0; i < RATE_LIMIT / 2; i++) await check("clean-read", 405, {}, { method: "PUT", ip: "9.9.9.8" }, sliding);
  clock += WINDOW_MS / 2;
  for (let i = 0; i < RATE_LIMIT / 2; i++) await check("clean-read", 405, {}, { method: "PUT", ip: "9.9.9.8" }, sliding);
  await check("clean-read", 429, {}, { method: "PUT", ip: "9.9.9.8" }, sliding);

  // Default Bankr deployment: no trusted IP header, so isolation comes from the verified payer.
  delete process.env.TRUSTED_CLIENT_IP_HEADER;
  const payerA = { "x-402-payer": `0x${"aa".repeat(20)}`, "x-forwarded-for": "1.1.1.1" };
  const payerB = { "x-402-payer": `0x${"BB".repeat(20)}` };
  const perPayer = auditGuard(["POST"], async () => ({}));
  for (let i = 0; i < RATE_LIMIT; i++) await check("clean-read", 405, {}, { method: "PUT", headers: payerA }, perPayer);
  await check("clean-read", 429, {}, { method: "PUT", headers: payerA }, perPayer);
  await check("clean-read", 429, {}, { method: "PUT", headers: { ...payerA, "x-forwarded-for": "2.2.2.2" } }, perPayer);
  await check("clean-read", 405, {}, { method: "PUT", headers: payerB }, perPayer);
  const unidentified = auditGuard(["POST"], async () => ({}));
  for (let i = 0; i < RATE_LIMIT; i++) {
    await check("clean-read", 405, {}, { method: "PUT", headers: { "x-forwarded-for": `3.3.3.${i}`, "x-402-payer": "not-a-wallet" } }, unidentified);
  }
  await check("clean-read", 429, {}, { method: "PUT", headers: { "x-forwarded-for": "4.4.4.4" } }, unidentified);
  await check("clean-read", 405, {}, { method: "PUT", headers: payerB }, unidentified);
  // A configured trusted IP header takes precedence; multi-value (appendable) headers are ignored.
  process.env.TRUSTED_CLIENT_IP_HEADER = "x-audit-test-ip";
  const perIp = auditGuard(["POST"], async () => ({}));
  for (let i = 0; i < RATE_LIMIT; i++) await check("clean-read", 405, {}, { method: "PUT", ip: "5.5.5.5", headers: payerA }, perIp);
  await check("clean-read", 429, {}, { method: "PUT", ip: "5.5.5.5", headers: payerB }, perIp);
  await check("clean-read", 405, {}, { method: "PUT", ip: "5.5.5.6", headers: payerA }, perIp);
  await check("clean-read", 405, {}, { method: "PUT", ip: "5.5.5.5, 6.6.6.6", headers: payerB }, perIp);
  mock.restoreAll();
  assert.ok(diagnostics.length > 0);
  for (const line of diagnostics) assert.doesNotMatch(line, leak);
  console.log(`PASS: ${count} audited responses; schemas, approvals, SSRF/DNS pinning, sizing, upstream failures and sliding-window limits.`);
} finally {
  mock.restoreAll();
  if (oldHeader === undefined) delete process.env.TRUSTED_CLIENT_IP_HEADER;
  else process.env.TRUSTED_CLIENT_IP_HEADER = oldHeader;
  if (oldKey === undefined) delete process.env.MINDCARE_INTERNAL_KEY;
  else process.env.MINDCARE_INTERNAL_KEY = oldKey;
  if (oldRpc === undefined) delete process.env.BASE_RPC_URL;
  else process.env.BASE_RPC_URL = oldRpc;
}
