import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { randomUUID } from "node:crypto";

export const RATE_LIMIT = 30;
export const WINDOW_MS = 60_000;
const MAX_CLIENTS = 10_000;
const MAX_INPUT_BYTES = 32_768;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

export function invalid(): never {
  throw new ApiError(400, "INVALID_INPUT");
}

export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  return value as Record<string, unknown>;
}

export function keys(value: Record<string, unknown>, allowed: readonly string[]): void {
  if (Object.keys(value).some((key) => !allowed.includes(key))) invalid();
}

export function numberIn(value: unknown, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) invalid();
  return value;
}

export async function jsonInput(req: Request): Promise<Record<string, unknown>> {
  if (!req.headers.get("content-type")?.split(";")[0]?.trim().match(/^application\/json$/i)) invalid();
  if (!req.body) invalid();
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_INPUT_BYTES) {
        await reader.cancel();
        invalid();
      }
      chunks.push(value);
    }
    return object(JSON.parse(Buffer.concat(chunks).toString("utf8")));
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(400, "INVALID_JSON");
  } finally {
    reader.releaseLock();
  }
}

export function publicIp(address: string): boolean {
  if (isIP(address) === 4) {
    const [a = 0, b = 0, c = 0] = address.split(".").map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224
      || (a === 100 && b >= 64 && b <= 127)
      || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99)))
      || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100)))
      || (a === 203 && b === 0 && c === 113));
  }
  // Only global unicast; mapped IPv4, local, multicast and transition ranges fail closed.
  if (isIP(address) !== 6 || !/^[23][0-9a-f]{3}:/i.test(address)) return false;
  const [first, second] = address.split(":").map((part) => parseInt(part || "0", 16));
  return first !== 0x2002 && first !== 0x3fff
    && !(first === 0x2001 && (second! <= 0x1ff || second === 0xdb8));
}

export function publicUrl(input: unknown): URL {
  if (typeof input !== "string" || input.length > 2048 || !/^https?:\/\/\S+$/.test(input)) invalid();
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return invalid();
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password
    || (url.port && url.port !== "80" && url.port !== "443")
    || hostname.endsWith(".") || !hostname
    || hostname === "localhost" || /\.(?:localhost|local|internal|home|lan|test|invalid)$/.test(hostname)
    || (isIP(hostname) ? !publicIp(hostname) : !hostname.includes("."))) invalid();
  url.hash = "";
  return url;
}

export interface RemoteResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  rawBytes: number;
  url: string;
}

interface RemoteOptions {
  method?: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
  redirects?: number;
}

async function oneRequest(url: URL, options: RemoteOptions, signal: AbortSignal): Promise<RemoteResponse> {
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = isIP(hostname)
    ? [{ address: hostname, family: isIP(hostname) }]
    : await dns.lookup(hostname, { all: true, verbatim: true });
  if (!addresses.length) throw new ApiError(502, "UPSTREAM_UNAVAILABLE");
  if (addresses.some(({ address }) => !publicIp(address))) throw new ApiError(400, "UNSAFE_TARGET");
  const pinned = addresses[0]!;
  if (signal.aborted) throw new ApiError(502, "UPSTREAM_UNAVAILABLE");
  return new Promise((resolve, reject) => {
    // Keep hostname for Host/TLS/SNI, but connect only to an already-validated address.
    const request = (url.protocol === "https:" ? https : http).request(url, {
      method: options.method ?? "GET",
      agent: false,
      family: pinned.family,
      signal,
      lookup: (_host, _options, callback) => callback(null, pinned.address, pinned.family),
      headers: {
        "User-Agent": "BankrCleanAPI",
        Accept: "application/json, text/html;q=0.9, text/plain;q=0.8",
        "Accept-Encoding": "identity",
        ...options.headers,
      },
    }, (response) => {
      const chunks: Buffer[] = [];
      let rawBytes = 0;
      response.on("data", (chunk: Buffer) => {
        rawBytes += chunk.length;
        if (rawBytes > (options.maxBytes ?? 1_048_576)) {
          response.destroy(new ApiError(502, "UPSTREAM_TOO_LARGE"));
        } else {
          chunks.push(chunk);
        }
      });
      response.on("error", reject);
      response.on("end", () => {
        if (response.headers["content-encoding"] && response.headers["content-encoding"] !== "identity") {
          reject(new ApiError(502, "UNSUPPORTED_ENCODING"));
          return;
        }
        resolve({
          status: response.statusCode ?? 502,
          headers: response.headers,
          body: Buffer.concat(chunks).toString("utf8"),
          rawBytes,
          url: url.href,
        });
      });
    });
    request.on("error", reject);
    request.end(options.body);
  });
}

export async function remote(input: string | URL, options: RemoteOptions = {}): Promise<RemoteResponse> {
  let url = publicUrl(String(input));
  const signal = AbortSignal.timeout(options.timeoutMs ?? 8000);
  try {
    for (let hop = 0; ; hop++) {
      // Race DNS too: resolver latency must not evade the overall deadline.
      const result = await new Promise<RemoteResponse>((resolve, reject) => {
        const abort = () => reject(new ApiError(502, "UPSTREAM_UNAVAILABLE"));
        signal.addEventListener("abort", abort, { once: true });
        if (signal.aborted) {
          signal.removeEventListener("abort", abort);
          abort();
          return;
        }
        oneRequest(url, options, signal).then(resolve, reject).finally(() => {
          signal.removeEventListener("abort", abort);
        });
      });
      if (![301, 302, 303, 307, 308].includes(result.status)) return result;
      if (hop >= (options.redirects ?? 0) || options.method === "POST" || !result.headers.location) {
        throw new ApiError(502, "UPSTREAM_REDIRECT");
      }
      url = publicUrl(new URL(result.headers.location, url).href);
    }
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(502, "UPSTREAM_UNAVAILABLE");
  }
}

export function remoteJson(response: RemoteResponse): unknown {
  if (response.status !== 200) throw new ApiError(502, "UPSTREAM_UNAVAILABLE");
  try {
    return JSON.parse(response.body);
  } catch {
    throw new ApiError(502, "UPSTREAM_INVALID_DATA");
  }
}

export function remoteObject(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiError(502, "UPSTREAM_INVALID_DATA");
  }
  return value as Record<string, unknown>;
}

export function sanitize(text: string): string {
  return text
    .replace(/\b(?:Error|TypeError|RangeError|SyntaxError):[^\n]*(?:\n\s+at [^\n]*)*/g, "[redacted]")
    .replace(/(?:\b[A-Za-z]:[\\/]|\\\\)[^\s"'<>]+/g, "[redacted]")
    .replace(/\/(?:home|Users|usr|var|etc|tmp|opt|srv|app|workspace|root|mnt|proc|sys|dev)(?=\/|[\s"'<>]|$)(?:\/[^\s"'<>]*)?/gi, "[redacted]")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (ip) => publicIp(ip) ? ip : "[redacted]")
    .replace(/\[?(?:(?:0*:){2,}[0-9a-f:.]*|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:.]+)\]?/gi, "[redacted]")
    .replace(/\b(?:nginx|apache|express|node\.?js|php|openresty|iis)[/\s][v\d][\w.-]*/gi, "[redacted]")
    .replace(/\b(?:x-powered-by|server)\s*:[^\r\n]*/gi, "[redacted]")
    .replace(/^\s*at\s+.+(?::\d+:\d+|\(.*\)).*$/gm, "[redacted]")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "");
}

function sanitizeValue(value: unknown): unknown {
  if (typeof value === "string") return sanitize(value);
  if (Array.isArray(value)) return value.map(sanitizeValue);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, sanitizeValue(item)]));
  }
  return value;
}

const PAYER = /^0x[0-9a-f]{40}$/;

/**
 * Per-client rate-limit key. Bankr's router never forwards the raw socket IP, so:
 * 1. an operator-confirmed, ingress-overwritten IP header (TRUSTED_CLIENT_IP_HEADER), else
 * 2. Bankr's router-verified `x-402-payer` wallet (the caller identity it signs/settles), else
 * 3. a conservative shared bucket for unidentified traffic.
 * Caller-controlled X-Forwarded-For is never trusted.
 */
export function clientKey(req: Request): string {
  const trustedHeader = process.env.TRUSTED_CLIENT_IP_HEADER;
  const candidate = trustedHeader && /^[a-z0-9-]+$/i.test(trustedHeader)
    ? req.headers.get(trustedHeader)?.trim()
    : null;
  if (candidate && isIP(candidate)) return `ip:${candidate}`;
  const payer = req.headers.get("x-402-payer")?.trim().toLowerCase();
  if (payer && PAYER.test(payer)) return `payer:${payer}`;
  return "shared-unidentified";
}

export function auditGuard(
  methods: readonly string[],
  run: (req: Request) => Promise<Record<string, unknown>>,
): (req: Request) => Promise<Response> {
  const clients = new Map<string, number[]>();
  let nextCleanup = 0;
  return async (req) => {
    const suppliedId = req.headers.get("x-request-id");
    const requestId = suppliedId && UUID.test(suppliedId) ? suppliedId : randomUUID();
    const now = Date.now();
    if (now >= nextCleanup) {
      for (const [ip, times] of clients) {
        if ((times.at(-1) ?? 0) <= now - WINDOW_MS) clients.delete(ip);
      }
      nextCleanup = now + WINDOW_MS;
    }
    const ip = clientKey(req);
    const times = (clients.get(ip) ?? []).filter((time) => time > now - WINDOW_MS);
    const limited = times.length >= RATE_LIMIT || (!clients.has(ip) && clients.size >= MAX_CLIENTS);
    if (!limited) {
      times.push(now);
      clients.set(ip, times);
    }
    const reset = Math.max(1, Math.ceil(((times[0] ?? now) + WINDOW_MS - now) / 1000));
    const headers = new Headers({
      "X-Request-Id": requestId,
      "RateLimit-Limit": String(RATE_LIMIT),
      "RateLimit-Remaining": String(Math.max(0, RATE_LIMIT - times.length)),
      "RateLimit-Reset": String(reset),
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": [...methods, "OPTIONS"].join(", "),
      "Access-Control-Allow-Headers": "Content-Type, X-Request-Id, Payment-Signature, X-Payment",
      "Access-Control-Expose-Headers": "X-Request-Id, RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset, Retry-After, Payment-Required, Payment-Response",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    });
    try {
      if (limited) {
        headers.set("Retry-After", String(reset));
        if (!times.length) headers.set("RateLimit-Remaining", "0");
        throw new ApiError(429, "RATE_LIMITED");
      }
      if (req.method === "OPTIONS") return new Response(null, { status: 204, headers });
      if (!methods.includes(req.method)) {
        headers.set("Allow", [...methods, "OPTIONS"].join(", "));
        throw new ApiError(405, "METHOD_NOT_ALLOWED");
      }
      const result = await run(req);
      return Response.json({ ...sanitizeValue(result) as Record<string, unknown>, requestId }, { status: 200, headers });
    } catch (error) {
      const known = error instanceof ApiError;
      const status = known ? error.status : 502;
      const code = known ? error.code : "SERVICE_UNAVAILABLE";
      if (status >= 500) console.error(JSON.stringify({ requestId, code }));
      return Response.json({ requestId, error: code }, { status, headers });
    }
  };
}
