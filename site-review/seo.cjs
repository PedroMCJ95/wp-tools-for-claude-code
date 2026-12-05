// SEO/GEO audit per page: title, description, canonical, robots, h1, heading jumps, alt, OG, JSON-LD and broken internal links.
// Usage: node seo.cjs <base-url> [comma,separated,routes]
const { loadPlaywright, routes } = require("./common.cjs");
if (!process.argv[2]) { console.error("Usage: node seo.cjs <base-url> [routes]"); process.exit(2); }
const [base, list] = [process.argv[2].replace(/\/$/, ""), process.argv[3]];
(async () => {
  const { chromium } = loadPlaywright();
  const b = await chromium.launch(); const pg = await b.newPage(); const links = new Set(); const problemsByPage = [];
  for (const u of await routes(pg, base, list)) {
    await pg.goto(base + u, { waitUntil: "networkidle" });
    const r = await pg.evaluate(() => {
      const q = (s) => document.querySelector(s);
      const meta = (n) => q(`meta[name="${n}"]`)?.content || q(`meta[property="${n}"]`)?.content || "";
      const hs = [...document.querySelectorAll("h1,h2,h3,h4,h5")].map((h) => +h.tagName[1]);
      const jumps = hs.slice(1).map((h, i) => (h - hs[i] > 1 ? `h${hs[i]}>h${h}` : "")).filter(Boolean);
      const ld = [...document.querySelectorAll('script[type="application/ld+json"]')].map((s) => {
        try { const j = JSON.parse(s.textContent); return [].concat(j["@graph"] || j).map((x) => x["@type"]).join("+"); } catch (e) { return "BROKEN JSON-LD"; } });
      return { lang: document.documentElement.lang, title: document.title, desc: meta("description"), canon: q("link[rel=canonical]")?.href || "",
        robots: meta("robots"), h1: document.querySelectorAll("h1").length, jumps, ld, og: !!meta("og:image"), tw: !!meta("twitter:card"),
        noAlt: [...document.querySelectorAll("img")].filter((i) => !i.hasAttribute("alt")).length,
        empty: [...document.querySelectorAll("a,button")].filter((a) => !(a.innerText.trim() || a.getAttribute("aria-label") || a.querySelector('img[alt]:not([alt=""])'))).length,
        links: [...document.querySelectorAll("a[href]")].map((a) => a.getAttribute("href")).filter((h) => h.startsWith("/") && !h.startsWith("//")) };
    });
    r.links.forEach((l) => links.add(l.split("#")[0]));
    const p = [];
    if (!r.lang) p.push("no lang");
    if (r.title.length < 25 || r.title.length > 62) p.push(`title of ${r.title.length} characters`);
    if (!r.robots.includes("noindex")) {
      if (r.desc.length < 110 || r.desc.length > 160) p.push(`description of ${r.desc.length} characters`);
      if (!r.canon) p.push("no canonical");
    }
    if (r.h1 !== 1) p.push(`${r.h1} h1`);
    if (r.jumps.length) p.push("heading jumps " + r.jumps.join(","));
    if (r.noAlt) p.push(`${r.noAlt} img without alt`);
    if (r.empty) p.push(`${r.empty} links/buttons without a name`);
    if (!r.og || !r.tw) p.push("missing Open Graph or Twitter card");
    if (r.ld.some((x) => x.includes("BROKEN"))) p.push("broken JSON-LD");
    console.log(`${u}  [${r.title}]  JSON-LD: ${r.ld.join(" | ") || "none"}${p.length ? "\n   PROBLEMS: " + p.join("; ") : "  OK"}`);
    if (p.length) problemsByPage.push(u);
  }
  const broken = [];
  for (const l of links) { if (!l) continue; const s = (await pg.request.get(base + l)).status(); if (s >= 400) broken.push(`${l} (${s})`); }
  for (const f of ["/robots.txt", "/sitemap.xml", "/llms.txt"]) { const s = (await pg.request.get(base + f)).status(); if (s !== 200) broken.push(`${f} (${s})`); }
  console.log("Broken internal links and base files: " + (broken.join(", ") || "none"));
  await b.close();
})();
