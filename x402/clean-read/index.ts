import { load } from "cheerio/slim";
import TurndownService from "turndown";
import {
  ApiError, auditGuard, invalid, jsonInput, keys, numberIn, publicUrl, remote, sanitize,
} from "../_shared/auditGuard.ts";

const converter = new TurndownService({ headingStyle: "atx", codeBlockStyle: "fenced", bulletListMarker: "-" });

const guarded = auditGuard(["GET", "POST"], async (req) => {
  let input: Record<string, unknown>;
  if (req.method === "GET") {
    const params = new URL(req.url).searchParams;
    if ([...params.keys()].some((key) => !["url", "maxChars"].includes(key) || params.getAll(key).length !== 1)) invalid();
    input = { url: params.get("url") };
    if (params.has("maxChars")) {
      const cap = params.get("maxChars")!;
      if (!/^[1-9]\d{0,4}$/.test(cap)) invalid();
      input.maxChars = Number(cap);
    }
  } else {
    input = await jsonInput(req);
    keys(input, ["url", "maxChars"]);
  }
  const url = publicUrl(input.url);
  const maxChars = input.maxChars === undefined ? 12000 : numberIn(input.maxChars, 1, 50000);
  if (!Number.isInteger(maxChars)) invalid();
  const page = await remote(url, { redirects: 3, timeoutMs: 8000, maxBytes: 2_097_152 });
  if (page.status !== 200) throw new ApiError(502, "UPSTREAM_UNAVAILABLE");
  const contentType = page.headers["content-type"]?.split(";")[0]?.toLowerCase().trim();
  if (contentType !== "text/html" && contentType !== "application/xhtml+xml" && contentType !== "text/plain") {
    throw new ApiError(502, "UNSUPPORTED_CONTENT");
  }
  let title = "";
  let description = "";
  let markdown: string;
  if (contentType === "text/plain") {
    markdown = page.body;
  } else {
    const $ = load(page.body);
    title = $("title").first().text().replace(/\s+/g, " ").trim().slice(0, 500);
    description = ($('meta[name="description" i]').first().attr("content") ?? "").trim().slice(0, 2000);
    $("head, script, style, nav, footer, aside, header, form, iframe, noscript, template, svg, canvas, object, embed, link, meta, [hidden], [aria-hidden=true]").remove();
    $("*").each((_index, element) => {
      const node = $(element);
      for (const attr of ["href", "src"]) {
        const value = node.attr(attr);
        if (!value) continue;
        try {
          const target = publicUrl(new URL(value, page.url).href);
          node.attr(attr, target.href);
        } catch {
          node.removeAttr(attr);
        }
      }
    });
    const main = $("main").first();
    const article = $("article").first();
    const body = main.length ? main : article.length ? article : $("body");
    markdown = converter.turndown((body.length ? body.html() : $.root().html()) ?? "");
  }
  markdown = sanitize(markdown).replace(/\n{3,}/g, "\n\n").trim();
  const truncated = markdown.length > maxChars;
  markdown = markdown.slice(0, maxChars);
  return {
    url: page.url, title: sanitize(title).slice(0, 500), description: sanitize(description).slice(0, 2000), markdown, cleanChars: markdown.length,
    rawBytes: page.rawBytes, truncated, timestamp: new Date().toISOString(),
  };
});

export default async function handler(req: Request): Promise<Response> {
  return guarded(req);
}
