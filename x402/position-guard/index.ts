import {
  ApiError, auditGuard, invalid, jsonInput, keys, numberIn, remote, remoteJson, remoteObject,
} from "../_shared/auditGuard.ts";

function metric(value: unknown, positive = true): number {
  if ((typeof value !== "string" && typeof value !== "number") || value === "") {
    throw new ApiError(502, "UPSTREAM_INVALID_DATA");
  }
  const result = Number(value);
  if (!Number.isFinite(result) || (positive && result <= 0)) throw new ApiError(502, "UPSTREAM_INVALID_DATA");
  return result;
}

async function binance(path: string, symbol: string): Promise<Record<string, unknown>> {
  const response = await remote(`https://fapi.binance.com/fapi/v1/${path}?symbol=${symbol}`, { timeoutMs: 5000 });
  if (response.status === 400) {
    let data: unknown;
    try {
      data = JSON.parse(response.body);
    } catch {
      throw new ApiError(502, "UPSTREAM_INVALID_DATA");
    }
    if (remoteObject(data).code === -1121) throw new ApiError(400, "UNSUPPORTED_SYMBOL");
  }
  return remoteObject(remoteJson(response));
}

const guarded = auditGuard(["POST"], async (req) => {
  const input = await jsonInput(req);
  keys(input, ["symbol", "side", "accountEquityUsd", "leverage", "stopLossPct", "maxRiskPct"]);
  if (typeof input.symbol !== "string" || !/^[A-Z0-9]{2,16}USDT$/.test(input.symbol)) invalid();
  const symbol = input.symbol;
  if (input.side !== "LONG" && input.side !== "SHORT") invalid();
  const side = input.side;
  const equity = numberIn(input.accountEquityUsd, Number.MIN_VALUE, 1_000_000_000_000);
  const leverage = numberIn(input.leverage, 1, 100);
  const stop = input.stopLossPct === undefined ? 2 : numberIn(input.stopLossPct, 0.01, 50);
  const risk = input.maxRiskPct === undefined ? 1 : numberIn(input.maxRiskPct, 0.01, 100);
  const reasons: string[] = [];
  const oracle = async (): Promise<string> => {
    try {
      const response = await remote("https://api.mindcare.agency/v1/analyze", {
        method: "POST", timeoutMs: 3000,
        headers: {
          "Content-Type": "application/json",
          ...(process.env.MINDCARE_INTERNAL_KEY ? { "X-Internal-Key": process.env.MINDCARE_INTERNAL_KEY } : {}),
        },
        body: JSON.stringify({ pair: symbol }),
      });
      const result = remoteObject(remoteJson(response));
      if (result.target_pair !== symbol) throw new ApiError(502, "UPSTREAM_INVALID_DATA");
      return "Mindcare queried; its published schema lacks mark, range and funding metrics. Binance metrics used.";
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      return "Mindcare unavailable; public Binance Futures fallback used.";
    }
  };
  const [oracleStatus, premium, ticker] = await Promise.all([
    oracle(), binance("premiumIndex", symbol), binance("ticker/24hr", symbol),
  ]);
  if (premium.symbol !== symbol || ticker.symbol !== symbol) throw new ApiError(502, "UPSTREAM_INVALID_DATA");
  const mark = metric(premium.markPrice);
  const high = metric(ticker.highPrice);
  const low = metric(ticker.lowPrice);
  const funding = metric(premium.lastFundingRate, false);
  const now = Date.now();
  const premiumTime = metric(premium.time);
  const closeTime = metric(ticker.closeTime);
  if (high < low || Math.abs(funding) > 1 || now - premiumTime > 300_000 || premiumTime > now + 60_000
    || now - closeTime > 300_000 || closeTime > now + 60_000) throw new ApiError(502, "UPSTREAM_INVALID_DATA");
  const range = (high - low) / mark * 100;
  const volatilityRegime = range >= 15 ? "EXTREME" : range >= 8 ? "HIGH" : range >= 3 ? "MODERATE" : "LOW";
  const recommendedLeverage = Math.max(1, Math.min(100, Math.floor(100 / (Math.max(2 * stop, 0.75 * range) + 0.6))));
  const liquidationBufferPct = Math.max(0, (1 / leverage - 0.006) * 100);
  const fundingSkewWarning = side === "LONG" ? funding >= 0.0005 : funding <= -0.0005;
  const blocked = range >= 15 || liquidationBufferPct <= stop || liquidationBufferPct < 1;
  const reduced = leverage > recommendedLeverage || range >= 8 || fundingSkewWarning;
  const rawPosition = Math.min(equity * risk / stop, equity * leverage, equity * recommendedLeverage);
  const maxSafePositionUsd = blocked ? 0 : Math.floor(rawPosition * 100) / 100;
  reasons.push(oracleStatus);
  if (blocked) reasons.push("Extreme daily range or planned stop too close to estimated liquidation: do not open.");
  if (leverage > recommendedLeverage) reasons.push("Intended leverage exceeds the volatility/stop-based ceiling.");
  if (range >= 8) reasons.push("Elevated daily high-low range; reduce exposure.");
  if (fundingSkewWarning) reasons.push("Funding costs are skewed against this side.");
  if (!blocked && !reduced) reasons.push("Within configured risk and leverage constraints.");
  reasons.push("Liquidation estimate assumes isolated collateral, 0.5% maintenance and 0.1% costs; exchange tiers, fees, slippage and gaps can invalidate it. Not financial advice.");
  return {
    symbol, side, verdict: blocked ? "BLOCK" : reduced ? "REDUCE_SIZE" : "ALLOW",
    maxSafePositionUsd, recommendedLeverage,
    liquidationBufferPct: Math.floor(liquidationBufferPct * 10000) / 10000,
    volatilityRegime, fundingSkewWarning, reasons, timestamp: new Date().toISOString(),
  };
});

export default async function handler(req: Request): Promise<Response> {
  return guarded(req);
}
