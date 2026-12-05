// Finds interactive elements with NO visual response on hover, and few-pixel misalignments.
// Usage: node hover.cjs <base-url> [comma,separated,routes]
const { loadPlaywright, routes } = require("./common.cjs");
if (!process.argv[2]) { console.error("Usage: node hover.cjs <base-url> [routes]"); process.exit(2); }
const [base, list] = [process.argv[2].replace(/\/$/, ""), process.argv[3]];
const PROPS = ["color", "backgroundColor", "textDecorationColor", "textDecorationLine", "textDecorationThickness", "boxShadow", "transform", "borderColor", "opacity", "filter", "outlineStyle"];
(async () => {
  const { chromium } = loadPlaywright();
  const b = await chromium.launch(); const pg = await b.newPage({ viewport: { width: 1440, height: 900 } });
  for (const u of await routes(pg, base, list)) {
    await pg.goto(base + u, { waitUntil: "networkidle" });
    const n = await pg.evaluate(() => {
      const els = [...document.querySelectorAll("a[href],button,summary,[role=button],input:not([type=hidden]),select,textarea,label[for]")]
        .filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== "hidden"; })
        // Out: the current menu page and the labels of text fields (they do not need a hover).
        .filter((e) => !e.matches("[aria-current]") && !(e.matches("label[for]") && document.getElementById(e.htmlFor)?.matches("input:not([type=checkbox]):not([type=radio]),textarea,select")));
      els.forEach((e, i) => e.setAttribute("data-hv", i)); return els.length;
    });
    const none = [];
    for (let i = 0; i < n; i++) {
      const loc = pg.locator(`[data-hv="${i}"]`);
      const read = () => loc.evaluate((e, P) => { const s = getComputedStyle(e); const im = e.querySelector("img"), inp = e.querySelector("input"); return P.map((p) => s[p]).join("|") + (im ? getComputedStyle(im).transform : "") + (inp ? getComputedStyle(inp).outlineStyle : ""); }, PROPS);
      try {
        await pg.mouse.move(0, 0); await pg.waitForTimeout(30);
        const before = await read(); await loc.hover({ timeout: 1500 }); await pg.waitForTimeout(260); const after = await read();
        if (before === after) none.push(await loc.evaluate((e) => `${e.tagName.toLowerCase()}${e.className ? "." + String(e.className).split(" ")[0] : ""} “${(e.innerText || e.getAttribute("aria-label") || e.name || "").trim().slice(0, 40)}”`));
      } catch (e) { /* out of view or covered: ignored */ }
    }
    // Misalignments: left edges of text blocks 2-8 px away from a more common edge.
    const mis = await pg.evaluate(() => {
      const edges = {}; const els = [...document.querySelectorAll("main h1,main h2,main h3,main p,main ul,main ol,main dl,main figure,main form,main nav")]
        .filter((e) => e.getBoundingClientRect().width > 0 && getComputedStyle(e).visibility !== "hidden")
        // Out: anything inside something rotated or scaled on purpose (tilted cards, hand-written notes).
        .filter((e) => { for (let a = e; a && a !== document.body; a = a.parentElement) if (getComputedStyle(a).transform !== "none") return false; return true; });
      els.forEach((e) => { const x = Math.round(e.getBoundingClientRect().left); (edges[x] = edges[x] || []).push(e); });
      const xs = Object.keys(edges).map(Number); const out = [];
      for (const x of xs) for (const y of xs) if (x !== y && Math.abs(x - y) >= 2 && Math.abs(x - y) <= 8 && edges[y].length > edges[x].length)
        out.push(`${edges[x].length} block(s) at x=${x} versus ${edges[y].length} at x=${y} (e.g. ${edges[x][0].tagName.toLowerCase()}.${edges[x][0].className || ""})`);
      return [...new Set(out)];
    });
    console.log(`${u}: ${n} interactive; without hover effect: ${none.length ? "\n   - " + none.join("\n   - ") : "none"}${mis.length ? "\n   MISALIGNMENTS:\n   - " + mis.join("\n   - ") : ""}`);
  }
  await b.close();
})();
