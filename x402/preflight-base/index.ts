import {
  ApiError, auditGuard, invalid, jsonInput, keys, publicUrl, remote, remoteJson, remoteObject,
} from "../_shared/auditGuard.ts";

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const MAX_UINT256 = (1n << 256n) - 1n;
const ADMIN_SELECTORS: Record<string, string> = {
  "8456cb59": "pause()",
  "f9f92be4": "blacklist(address)",
  "ffecf516": "addBot(address)",
  "bc337182": "setMaxTx(uint256)",
  "2e5bb6ff": "setTax(uint256)",
  "40c10f19": "mint(address,uint256)",
  "3659cfe6": "upgradeTo(address)",
  "4f1ef286": "upgradeToAndCall(address,bytes)",
};

function address(value: unknown): string {
  if (typeof value !== "string" || !ADDRESS.test(value)) invalid();
  return value;
}

function approval(data: string): { unlimited: boolean; spender: string | null } {
  const selector = data.slice(2, 10).toLowerCase();
  if (!["095ea7b3", "39509351", "d505accf"].includes(selector)) return { unlimited: false, spender: null };
  const permit = selector === "d505accf";
  if (data.length !== 10 + (permit ? 7 : 2) * 64) invalid();
  const words = data.slice(10).match(/.{64}/g)!;
  const addresses = permit ? words.slice(0, 2) : words.slice(0, 1);
  if (addresses.some((word) => !/^0{24}[0-9a-f]{40}$/i.test(word))) invalid();
  if (permit && BigInt(`0x${words[4]!}`) > 255n) invalid();
  return {
    unlimited: BigInt(`0x${words[permit ? 2 : 1]!}`) === MAX_UINT256,
    spender: `0x${words[permit ? 1 : 0]!.slice(24)}`,
  };
}

function scan(code: string): string[] {
  const bytes = Buffer.from(code.slice(2), "hex");
  const found = new Set<string>();
  for (let i = 0; i < bytes.length;) {
    const opcode = bytes[i++]!;
    if (opcode < 0x60 || opcode > 0x7f) continue;
    const count = opcode - 0x5f;
    const data = bytes.subarray(i, i + count);
    if (data.length === count) {
      // Inspect PUSH operands, not incidental bytes spanning EVM instruction boundaries.
      for (let offset = 0; offset + 4 <= count; offset++) {
        const flag = ADMIN_SELECTORS[data.subarray(offset, offset + 4).toString("hex")];
        if (flag) found.add(flag);
      }
    }
    i += count;
  }
  return [...found].sort();
}

const guarded = auditGuard(["POST"], async (req) => {
  const input = await jsonInput(req);
  keys(input, ["to", "tokenAddress", "calldata", "valueWei", "rpcUrl"]);
  const to = address(input.to);
  const token = input.tokenAddress === undefined ? undefined : address(input.tokenAddress);
  const data = input.calldata;
  if (data !== undefined && (typeof data !== "string" || data.length > 30000 || !/^0x(?:[a-fA-F0-9]{2})*$/.test(data))) invalid();
  const calldata = typeof data === "string" ? data : undefined;
  const value = input.valueWei === undefined ? "0" : input.valueWei;
  if (typeof value !== "string" || !/^(?:0|[1-9]\d{0,77})$/.test(value) || BigInt(value) > MAX_UINT256) invalid();
  const decoded = approval(calldata ?? "0x");
  const rpcUrl = publicUrl(input.rpcUrl === undefined ? process.env.BASE_RPC_URL ?? "https://mainnet.base.org" : input.rpcUrl);
  if (rpcUrl.protocol !== "https:") invalid();
  async function rpc(method: string, params: unknown[]): Promise<Record<string, unknown>> {
    const response = await remote(rpcUrl, {
      method: "POST", timeoutMs: 5000,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const result = remoteObject(remoteJson(response));
    if (result.jsonrpc !== "2.0" || result.id !== 1) throw new ApiError(502, "UPSTREAM_INVALID_DATA");
    return result;
  }
  const chain = await rpc("eth_chainId", []);
  if (typeof chain.result !== "string" || !/^0x[0-9a-f]+$/i.test(chain.result)
    || BigInt(chain.result) !== 8453n) throw new ApiError(502, "BASE_MAINNET_REQUIRED");
  async function codeAt(target: string): Promise<string> {
    const response = await rpc("eth_getCode", [target, "latest"]);
    if (response.error || typeof response.result !== "string" || !/^0x(?:[a-f0-9]{2})*$/i.test(response.result)) {
      throw new ApiError(502, "UPSTREAM_INVALID_DATA");
    }
    return response.result;
  }
  const [code, tokenCode] = await Promise.all([codeAt(to), token ? codeAt(token) : Promise.resolve(undefined)]);
  const isContract = code !== "0x";
  const adminFlags = [...new Set([...scan(code), ...(tokenCode ? scan(tokenCode) : [])])].sort();
  let simulationOk: boolean | null = null;
  if (calldata !== undefined) {
    const simulated = await rpc("eth_call", [{ to, data: calldata, value: `0x${BigInt(value).toString(16)}` }, "latest"]);
    if (simulated.error) {
      const error = remoteObject(simulated.error);
      // Code 3 is the standard execution-reverted response; transport/provider errors are not reverts.
      if (error.code !== 3 && !(error.code === -32000 && typeof error.message === "string"
        && /execution reverted/i.test(error.message))) throw new ApiError(502, "SIMULATION_UNAVAILABLE");
      simulationOk = false;
    } else {
      if (typeof simulated.result !== "string" || !/^0x(?:[a-f0-9]{2})*$/i.test(simulated.result)) {
        throw new ApiError(502, "UPSTREAM_INVALID_DATA");
      }
      simulationOk = true;
    }
  }
  const reasons = ["Heuristic only: proxy implementations and sender-specific behavior are not resolved."];
  if (calldata !== undefined) reasons.push("Simulation omits from; it does not represent a particular signing wallet.");
  if (decoded.unlimited) reasons.push("Unlimited token allowance.");
  if (decoded.spender && /^0x0{40}$/i.test(decoded.spender)) reasons.push("Approval spender is the zero address.");
  if (adminFlags.length) reasons.push("Privileged selectors detected; presence does not prove malicious behavior.");
  if (!isContract) reasons.push("Target has no deployed bytecode.");
  if (tokenCode === "0x") reasons.push("Token address has no deployed bytecode.");
  if (simulationOk === false) reasons.push("Read-only simulation reverted.");
  const riskScore = Math.min(100, (decoded.unlimited ? 50 : 0) + Math.min(30, adminFlags.length * 10)
    + (!isContract ? 15 : 0) + (tokenCode === "0x" ? 40 : 0) + (simulationOk === false ? 70 : 0)
    + (decoded.spender && /^0x0{40}$/i.test(decoded.spender) ? 40 : 0));
  return {
    verdict: riskScore >= 70 || tokenCode === "0x" ? "BLOCK" : riskScore > 0 ? "WARN" : "PASS",
    riskScore, isContract, unlimitedApproval: decoded.unlimited, adminFlags, simulationOk,
    summary: reasons.join(" "), timestamp: new Date().toISOString(),
  };
});

export default async function handler(req: Request): Promise<Response> {
  return guarded(req);
}
