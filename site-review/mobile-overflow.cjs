// Mobile overflow with real device emulation (viewport, DPR, isMobile, touch, UA).
// Detects what the page-level "no horizontal overflow" check misses: text that spills out of its button or box,
// elements that go past the viewport, clipped text (overflow hidden with scrollWidth > clientWidth),
// and touch targets < 44 px.
// Usage: node mobile-overflow.cjs <url> [comma,separated,routes] [screenshots-folder]
const { loadPlaywright, routes } = require("./common.cjs");
const { chromium, webkit, devices } = loadPlaywright();
const fs = require("fs"), path = require("path");

const DEVICES = [
  ["iPhone SE", "webkit"], ["iPhone SE (3rd gen)", "webkit"], ["iPhone 13 Mini", "webkit"], ["iPhone 15", "webkit"],
  ["iPhone 14 Pro Max", "webkit"], ["Galaxy S8", "chromium"], ["Pixel 7", "chromium"],
];
const EXTRA = [{ name: "320 px (minimum)", engine: "chromium", ctx: { viewport: { width: 320, height: 640 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true } }];
const SMALL_TOUCH = "touch target < 44px";

async function analyze(pg) {
  return pg.evaluate(() => {
    const vw = document.documentElement.clientWidth, out = [];
    const sel = (e) => {
      let s = e.tagName.toLowerCase();
      if (e.id) return s + "#" + e.id;
      if (e.classList.length) s += "." + [...e.classList].slice(0, 2).join(".");
      const p = e.parentElement;
      return (p && p !== document.body ? (p.classList.length ? "." + p.classList[0] + " > " : p.tagName.toLowerCase() + " > ") : "") + s;
    };
    const txt = (e) => (e.innerText || e.value || e.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 40);
    const visible = (e, r) => r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== "hidden" && getComputedStyle(e).display !== "none";
    for (const e of document.querySelectorAll("body *")) {
      const r = e.getBoundingClientRect();
      if (!visible(e, r)) continue;
      const cs = getComputedStyle(e);
      if (cs.position === "fixed" && r.width >= vw - 1) continue;
      // Hidden on purpose: screen-reader-only (1 px / clip-path) and off-screen traps.
      if (r.width <= 2 || r.height <= 2 || cs.clipPath.startsWith("inset(50%") || r.right < -1000) continue;
      // 1) Goes past the viewport on the right or the left (without being inside a horizontal scroller).
      let inScroller = false, clippedInside = false;
      for (let a = e.parentElement; a && a !== document.documentElement; a = a.parentElement) {
        const ox = getComputedStyle(a).overflowX;
        if (ox === "auto" || ox === "scroll") { inScroller = true; break; }
        if ((ox === "hidden" || ox === "clip") && a !== document.body) {
          // Clipping container: if an element with text or an interactive one goes past it, it looks cut off.
          const ar = a.getBoundingClientRect();
          const useful = /^(A|BUTTON|INPUT|LABEL|SUMMARY|H1|H2|H3|H4|P|LI|SPAN|STRONG|EM|DT|DD|FIGCAPTION)$/.test(e.tagName) && txt(e);
          if (useful && (r.right > ar.right + 1 || r.left < ar.left - 1)) {
            out.push({ type: "clipped by its container", sel: sel(e), txt: txt(e), data: `elem ${Math.round(r.left)}->${Math.round(r.right)}, clipped by ${sel(a)} ${Math.round(ar.left)}->${Math.round(ar.right)}` });
          }
          // What overflows is clipped by that container: it only counts if the container itself goes out.
          if (ar.left >= -1 && ar.right <= vw + 1) clippedInside = true;
          break;
        }
      }
      // A nested svg clips by default but can be wider than the screen: also look at the ones further up.
      for (let a = e.parentElement; !clippedInside && a && a !== document.body; a = a.parentElement) {
        const ox = getComputedStyle(a).overflowX;
        if (ox !== "hidden" && ox !== "clip") continue;
        const ar = a.getBoundingClientRect();
        if (ar.left >= -1 && ar.right <= vw + 1) clippedInside = true;
      }
      if (!inScroller && !clippedInside && (r.right > vw + 1 || r.left < -1) && !/rotate|matrix/.test(cs.transform)) {
        out.push({ type: "outside the viewport", sel: sel(e), txt: txt(e), data: `x ${Math.round(r.left)}->${Math.round(r.right)} (vw ${vw})` });
      }
      // 2) Content wider than its box (text that spills out of buttons, chips, cells...).
      const hasText = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
      if (hasText && e.scrollWidth > e.clientWidth + 2 && e.clientWidth > 0 && cs.overflowX !== "auto" && cs.overflowX !== "scroll") {
        out.push({ type: cs.overflowX === "hidden" || cs.overflowX === "clip" ? "clipped text" : "text spills out of its box",
          sel: sel(e), txt: txt(e), data: `content ${e.scrollWidth}px in box ${e.clientWidth}px` });
      }
      // 3) Child that goes past its parent when the parent has a visible border/background (button inside a card, etc.).
      const p = e.parentElement;
      if (p && p !== document.body && /^(A|BUTTON|LABEL|INPUT|SELECT|TEXTAREA|SUMMARY|IMG|SPAN|STRONG|EM)$/.test(e.tagName)) {
        const pr = p.getBoundingClientRect(), pcs = getComputedStyle(p);
        const boxed = pcs.borderStyle !== "none" || pcs.backgroundColor !== "rgba(0, 0, 0, 0)" || pcs.boxShadow !== "none";
        if (boxed && (r.right > pr.right + 2 || r.left < pr.left - 2) && pcs.overflowX === "visible") {
          out.push({ type: "overflows its container", sel: sel(e), txt: txt(e), data: `child ${Math.round(r.left)}->${Math.round(r.right)}, parent ${Math.round(pr.left)}->${Math.round(pr.right)}` });
        }
      }
      // 4) Small touch targets.
      if (/^(A|BUTTON|SUMMARY|INPUT|SELECT|TEXTAREA)$/.test(e.tagName) || e.getAttribute("role") === "button") {
        const inText = e.tagName === "A" && cs.display === "inline" && e.closest("p,li,dd,td,label");  // WCAG 2.5.8: links inside a sentence are exempt
        if (!inText && (r.height < 44 || r.width < 44) && !(e.type === "checkbox" || e.type === "radio")) {
          out.push({ type: "touch target < 44px", sel: sel(e), txt: txt(e), data: `${Math.round(r.width)}x${Math.round(r.height)}` });
        }
      }
    }
    // 5) Page-level horizontal scroll.
    const docOver = document.documentElement.scrollWidth > vw + 1;
    if (docOver) out.push({ type: "page scrolls horizontally", sel: "html", txt: "", data: `${document.documentElement.scrollWidth}px > ${vw}px` });
    return out;
  });
}

// Self-test: a deliberately broken page and a clean one, in Chromium (no network, no WebKit needed).
async function selfTest() {
  const BAD = `<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="margin:0"><main><button style="width:60px;white-space:nowrap">A very long button label</button><div style="width:900px;height:20px;background:#eee">wide</div><a href="#" style="display:block;width:20px;height:20px">x</a></main></body></html>`;
  const GOOD = `<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="margin:0"><main><button style="width:200px;height:48px">OK</button><p>Some text</p></main></body></html>`;
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 320, height: 640 }, isMobile: true, hasTouch: true });
  const pg = await ctx.newPage();
  await pg.setContent(BAD);
  const bad = (await analyze(pg)).map((h) => h.type);
  await pg.setContent(GOOD);
  const good = (await analyze(pg)).map((h) => h.type);
  await b.close();
  const need = ["page scrolls horizontally", "outside the viewport", "text spills out of its box", SMALL_TOUCH];
  const missing = need.filter((t) => !bad.includes(t));
  if (missing.length || good.length) { console.error(`SELF-TEST mobile-overflow: FAIL (missing: ${missing.join(", ") || "-"}; false positives: ${good.join(", ") || "-"})`); process.exit(1); }
  console.log("SELF-TEST mobile-overflow: OK");
}

(async () => {
  if (process.argv[2] === "--self-test") return selfTest();
  const [base, list, folder] = process.argv.slice(2);
  if (!base) { console.error("Usage: node mobile-overflow.cjs <url> [routes] [folder]"); process.exit(2); }
  if (folder) fs.mkdirSync(folder, { recursive: true });
  const engines = { chromium: await chromium.launch(), webkit: await webkit.launch() };
  const routesPage = await (await engines.chromium.newContext()).newPage();
  const rs = await routes(routesPage, base.replace(/\/$/, ""), list);
  const all = [...DEVICES.map(([n, m]) => ({ name: n, engine: m, ctx: devices[n] })), ...EXTRA];
  const summary = new Map();
  for (const d of all) {
    const ctx = await engines[d.engine].newContext({ ...d.ctx });
    const pg = await ctx.newPage();
    for (const r of rs) {
      await pg.goto(base.replace(/\/$/, "") + r, { waitUntil: "networkidle" });
      await pg.evaluate(() => document.fonts.ready);
      const found = await analyze(pg);
      for (const h of found) {
        const k = `${r} | ${h.type} | ${h.sel} | ${h.txt}`;
        if (!summary.has(k)) summary.set(k, { ...h, route: r, on: [] });
        summary.get(k).on.push(`${d.name}: ${h.data}`);
      }
      if (folder && found.some((h) => h.type !== SMALL_TOUCH)) {
        const f = path.join(folder, `${d.name.replace(/\W+/g, "_")}${r.replace(/\W+/g, "_")}.png`);
        await pg.screenshot({ path: f, fullPage: true });
      }
    }
    await ctx.close();
  }
  for (const m of Object.values(engines)) await m.close();
  const order = ["page scrolls horizontally", "outside the viewport", "clipped by its container", "text spills out of its box", "clipped text", "overflows its container", SMALL_TOUCH];
  const rows = [...summary.values()].sort((a, b) => order.indexOf(a.type) - order.indexOf(b.type) || a.route.localeCompare(b.route));
  if (!rows.length) { console.log(`No overflow on ${all.length} devices x ${rs.length} pages.`); return; }
  for (const f of rows) console.log(`[${f.type}] ${f.route}  ${f.sel}  “${f.txt}”  - ${f.on.length}/${all.length} dev.: ${f.on.slice(0, 3).join("; ")}`);
  console.log(`\n${rows.length} findings on ${all.length} devices x ${rs.length} pages.`);
})();
