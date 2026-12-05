// Shared helpers: loads Playwright (peer dependency) and gets the routes from the sitemap.
const fs = require("fs"), path = require("path"), os = require("os");

// Keeps the first Playwright whose Chromium is downloaded: an npx cache can hold a newer version without browsers,
// and that would break every script. Lookup order: PLAYWRIGHT_PATH, the project's node_modules, the npx cache.
function loadPlaywright() {
  const cands = [];
  if (process.env.PLAYWRIGHT_PATH) cands.push(process.env.PLAYWRIGHT_PATH);
  for (const dir of [process.cwd(), __dirname]) {
    try { cands.push(path.dirname(require.resolve("playwright/package.json", { paths: [dir] }))); } catch {}
  }
  const npx = path.join(os.homedir(), ".npm/_npx");
  for (const d of fs.existsSync(npx) ? fs.readdirSync(npx) : []) cands.push(path.join(npx, d, "node_modules/playwright"));
  let first = null;
  for (const p of cands) {
    if (!fs.existsSync(p)) continue;
    try {
      const pw = require(p);
      first = first || pw;
      if (fs.existsSync(pw.chromium.executablePath())) return pw;
    } catch {}
  }
  if (first) return first;
  throw new Error("Playwright not found. Run once: npm i -D playwright && npx playwright install chromium");
}

async function routes(pg, base, list) {
  if (list) return list.split(",").map((s) => s.trim()).filter(Boolean);
  const r = await pg.request.get(base + "/sitemap.xml");
  if (!r.ok()) return ["/"];
  const locs = [...(await r.text()).matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1]).pathname);
  return locs.length ? locs : ["/"];
}

module.exports = { loadPlaywright, routes };
