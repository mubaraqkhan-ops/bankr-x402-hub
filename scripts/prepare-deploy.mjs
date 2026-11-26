import { build } from "esbuild";
import { existsSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../", import.meta.url));
const config = JSON.parse(await readFile(join(root, "bankr.x402.json"), "utf8"));
const staged = join(root, ".bankr-deploy");
await rm(staged, { recursive: true, force: true });
await mkdir(staged, { recursive: true });
let total = 0;

for (const name of Object.keys(config.services)) {
  const result = await build({
    entryPoints: [join(root, "x402", name, "index.ts")],
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node22",
    minify: true,
    write: false,
    // Inline local code (_shared) only; Bankr installs npm dependencies server-side from package.json.
    packages: "external",
  });
  const output = result.outputFiles[0];
  if (!output || output.contents.length > 1_000_000) throw new Error(`Deployment source exceeds Bankr limit: ${name}`);
  const directory = join(staged, "x402", name);
  await mkdir(directory, { recursive: true });
  await writeFile(join(directory, "index.ts"), output.contents);
  const manifest = join(root, "x402", name, "package.json");
  if (existsSync(manifest)) {
    const { dependencies } = JSON.parse(await readFile(manifest, "utf8"));
    await writeFile(join(directory, "package.json"), `${JSON.stringify({ name: `bankr-${name}`, private: true, type: "module", dependencies }, null, 2)}\n`);
  }
  total += output.contents.length;
  console.log(`Prepared ${name}: ${output.contents.length} bytes`);
}
console.log(`Total upload source: ${total} bytes`);

await writeFile(join(staged, "bankr.x402.json"), `${JSON.stringify(config, null, 2)}\n`);
console.log("Staging complete. Run the audit on staged handlers, then deploy from .bankr-deploy.");
