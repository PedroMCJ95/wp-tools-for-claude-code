// MINIMUM review before telling anyone that a site (or a staging site) is ready to look at. It catches what a plain
// "no horizontal overflow" sweep misses: broken grids, a menu item that goes nowhere, an empty 404, huge icons,
// notices stepping on each other, low contrast.
//
// Usage: node quick-review.cjs <url> [comma,separated,routes]
//        node quick-review.cjs --self-test
// Without routes: home page + up to 4 URLs from each child sitemap + an invented 404.
// Exit code 1 on hard failures, 2 if an anti-bot blocks the browser (then repeat with the --mcp mode below).
// Environment (all optional):
//   QUICK_REVIEW_RESOLVER="domain=IP[,domain=IP]"  force Chromium to resolve domains to an IP (migrations, before a DNS switch);
//                                                  internal certificates are accepted. The link check uses Node's HTTP client
//                                                  (system DNS), so that part looks at the old server.
//   QUICK_REVIEW_STORAGE=<file>                    Playwright storage state (a logged-in session)
//   QUICK_REVIEW_HTTP_USER / QUICK_REVIEW_HTTP_PASSWORD   HTTP basic auth (a protected staging site)
const { loadPlaywright } = require("./common.cjs");
const { chromium, webkit, devices } = loadPlaywright();

// MCP mode (sites with anti-bots): generates a script for a Playwright MCP server that reuses an already open tab.
//   node quick-review.cjs --mcp <url> <routes> > tmp/review-mcp.js
//   then run it with the MCP tool that evaluates code (filename: tmp/review-mcp.js)
if (process.argv[2] === "--mcp") {
  const b = (process.argv[3] || "").replace(/\/$/, ""), rs = (process.argv[4] || "/").split(",");
  rs.push("/this-does-not-exist-mcp/");
  process.stdout.write(`async (page) => {
  const B = ${JSON.stringify(b)}, ROUTES = ${JSON.stringify(rs)};
  const measure = ${measure.toString()};
  const out = [];
  for (const w of [375, 320, 1440]) {
    const p2 = await page.context().newPage();
    const cdp = await page.context().newCDPSession(p2);
    await cdp.send('Network.enable'); await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    if (w < 1000) { await cdp.send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 }); await cdp.send('Network.setUserAgentOverride', { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1' }); }
    await p2.setViewportSize({ width: w, height: 800 });
    let errs = []; p2.on('pageerror', e => errs.push('JS ' + e.message.slice(0, 80)));
    for (const r of ROUTES) {
      errs = [];
      let st = 0; try { const res = await p2.goto(B + r + (r.includes('?') ? '&' : '?') + 'nc=' + Date.now(), { waitUntil: 'load', timeout: 60000 }); st = res ? res.status() : 0; } catch (e) { out.push(w + ' ' + r + ': does not load'); continue; }
      const is404 = r.startsWith('/this-does-not-exist-');
      if (is404 && st !== 404) out.push(w + ' 404 returns ' + st); if (!is404 && st >= 400) out.push(w + ' ' + r + ': HTTP ' + st);
      await p2.evaluate(async () => { for (let y = 0; y < document.body.scrollHeight; y += 600) { window.scrollTo(0, y); await new Promise(s => setTimeout(s, 80)); } window.scrollTo(0, 0); });
      await p2.waitForTimeout(600);
      const m = await p2.evaluate(measure);
      m.f.forEach(x => out.push(w + ' ' + (is404 ? '404' : r) + ': ' + x)); errs.forEach(x => out.push(w + ' ' + r + ': ' + x));
    }
    await p2.close();
  }
  return out.length ? out.length + ' failures\\n' + [...new Set(out)].join('\\n') : 'OK: 0 failures';
}
`);
  process.exit(0);
}

// Everything that is measured inside the page. Self-contained: it is also serialized for the MCP mode.
function measure() {
  const cw = document.documentElement.clientWidth;
  const vis = (el) => { const b = el.getBoundingClientRect(); const cs = getComputedStyle(el); return b.width > 0 && b.height > 0 && cs.visibility !== "hidden" && cs.display !== "none" && +cs.opacity > 0.05; };
  const nom = (el) => (el.tagName.toLowerCase() + "." + (el.className || "").toString().trim().split(/\s+/)[0]).slice(0, 50);
  const f = [];
  const over = document.documentElement.scrollWidth - cw;
  if (over > 1) f.push("HORIZONTAL OVERFLOW " + over + "px");
  // Grids: each child should measure about width/columns (grids broken by plugin CSS).
  document.querySelectorAll("ul.products, [class*='__grid'], .wp-block-post-template").forEach((u) => {
    if (!vis(u) || u.children.length < 2) return;
    const lis = [...u.children].filter(vis); if (lis.length < 2) return;
    const uw = u.getBoundingClientRect().width;
    // Columns = elements of the first row (with an incomplete last row, total/rows came out too low and everything looked "narrow").
    // In display:grid the columns come from grid-template-columns: with a first child spanning the full width
    // (grid-column: 1 / -1) the first row has 1 element and a 2-column footer would look "narrow".
    const top0 = lis[0].getBoundingClientRect().top;
    const gtc = getComputedStyle(u).display.includes("grid") ? getComputedStyle(u).gridTemplateColumns.trim().split(/\s+/).filter((t) => /px$/.test(t)).length : 0;
    const cols = gtc || Math.max(1, lis.filter((l) => Math.abs(l.getBoundingClientRect().top - top0) < 3).length);
    const bad = lis.filter((l) => l.getBoundingClientRect().width < (uw / cols) * 0.7).length;
    if (bad) f.push("GRID " + nom(u) + ": " + bad + " of " + lis.length + " narrow (" + cols + " col)");
  });
  // Broken images and giant icons (SVG or small images stretched).
  [...document.images].filter(vis).forEach((i) => {
    const w = i.getBoundingClientRect().width;
    if (i.complete && i.naturalWidth === 0 && i.src && !i.src.startsWith("data:")) f.push("BROKEN IMAGE " + i.src.replace(location.origin, "").slice(0, 70));
    else if ((/\.svg(\?|$)/.test(i.currentSrc || i.src) || (i.naturalWidth && i.naturalWidth <= 128)) && w > cw * 0.4 && !i.closest("header, .site-header, [class*='logo']")) f.push("GIANT ICON " + (i.src.split("/").pop() || "").slice(0, 40) + " at " + Math.round(w) + "px");
  });
  // Air between sections: consecutive sibling blocks of main, both with visible fill (own background or a full-bleed
  // background made with a giant box-shadow), with at least one "card" box (not full-bleed) and less than 24 px of gap
  // between their visible boxes (hard shadow included). Two contiguous full-bleed bands do not count: each carries its own padding.
  (() => {
    const mn = document.querySelector("main, #main, .site-main"); if (!mn) return;
    const rgba = (c) => (c.match(/[\d.]+/g) || []).map(Number);
    const fill = (el) => {
      const cs = getComputedStyle(el), bg = rgba(cs.backgroundColor);
      const shadows = cs.boxShadow === "none" ? [] : [...cs.boxShadow.matchAll(/(rgba?\([^)]*\))\s+(-?[\d.]+)px\s+(-?[\d.]+)px\s+([\d.]+)px\s+(-?[\d.]+)px/g)];
      // Full-bleed: background extended by a giant shadow, or the box itself takes the whole width (band).
      const bleed = shadows.some((m) => +m[5] >= 200 && +m[4] === 0) || el.getBoundingClientRect().width >= document.documentElement.clientWidth - 2;
      const bb = rgba(getComputedStyle(document.body).backgroundColor), hasBg = bg.length >= 3 && (bg.length < 4 || bg[3] > 0.05) && bg.slice(0, 3).join() !== bb.slice(0, 3).join();
      let ext = 0; shadows.forEach((m) => { if (+m[5] < 200 && +m[4] === 0) ext = Math.max(ext, +m[3] + +m[5]); });
      return { full: bleed || hasBg, bleed, ext };
    };
    const ok = (e) => vis(e) && !["absolute", "fixed"].includes(getComputedStyle(e).position) && !/^(script|style)$/i.test(e.tagName);
    let kids = [...mn.children].filter(ok);
    if (kids.length === 1 && kids[0].children.length > 1) kids = [...kids[0].children].filter(ok);
    for (let i = 0; i + 1 < kids.length; i++) {
      const a = fill(kids[i]), b = fill(kids[i + 1]);
      if (!a.full || !b.full || (a.bleed && b.bleed)) continue;
      const gap = kids[i + 1].getBoundingClientRect().top - (kids[i].getBoundingClientRect().bottom + a.ext);
      if (gap < 24) f.push("NO AIR between sections: " + nom(kids[i]) + " and " + nom(kids[i + 1]) + " (" + Math.round(gap) + " px, minimum 24)");
    }
  })();
  // Empty page: main without text (e.g. a theme without 404.php).
  const main = document.querySelector("main, #main, .site-main");
  if (main && main.innerText.trim().length < 30 && !main.querySelector("img, video, iframe")) f.push("EMPTY MAIN");
  if (!document.querySelector("h1")) f.push("NO H1");
  // WooCommerce notices with the ::before icon on top of the text.
  document.querySelectorAll(".woocommerce-message, .woocommerce-info, .woocommerce-error").forEach((n) => {
    if (!vis(n)) return; const b = getComputedStyle(n, "::before");
    if (b.content !== "none" && b.position === "absolute" && parseFloat(getComputedStyle(n).paddingLeft) < 28) f.push("NOTICE with icon over the text: “" + n.innerText.trim().slice(0, 30) + "”");
  });
  // Default category in plain sight.
  const txt = document.body.innerText;
  const unc = (txt.match(/\bUncategorized\b/g) || []).length;
  if (unc) f.push("“Uncategorized” visible x" + unc);
  // Text contrast on a plain background (WCAG AA).
  const lum = (c) => (c.match(/[\d.]+/g) || [0, 0, 0]).slice(0, 3).map(Number).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }).reduce((s, v, k) => s + v * [0.2126, 0.7152, 0.0722][k], 0);
  const backdrop = (el) => { while (el) { const cs = getComputedStyle(el); if (cs.backgroundImage !== "none") return null; const m = (cs.backgroundColor.match(/[\d.]+/g) || []).map(Number); if (m.length && (m.length < 4 || m[3] > 0.6)) return cs.backgroundColor; /* background painted with an absolute ::before (full-bleed sections) */ const pb = getComputedStyle(el, "::before"); if (pb.content !== "none" && (pb.position === "absolute" || pb.position === "fixed") && parseFloat(pb.width) >= el.getBoundingClientRect().width * 0.5 && parseFloat(pb.height) >= el.getBoundingClientRect().height * 0.5) { /* a small ::before (bullet, rule) is not the text background */ if (pb.backgroundImage !== "none") return null; const pm = (pb.backgroundColor.match(/[\d.]+/g) || []).map(Number); if (pm.length && (pm.length < 4 || pm[3] > 0.6)) return pb.backgroundColor; } el = el.parentElement; } return "rgb(255,255,255)"; };
  const lows = new Set();
  document.querySelectorAll("body *").forEach((el) => {
    if (!vis(el) || ![...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim().length > 1)) return;
    if (el.closest("[disabled], .disabled, .is-out-of-stock, .is-unavailable, #wpadminbar, .screen-reader-text")) return;
    const bg = backdrop(el); if (!bg) return;
    const cs = getComputedStyle(el); let fg = cs.color; const a = (fg.match(/[\d.]+/g) || []).map(Number), bb = bg.match(/[\d.]+/g).map(Number);
    if (a.length > 3) fg = `rgb(${a[0] * a[3] + bb[0] * (1 - a[3])},${a[1] * a[3] + bb[1] * (1 - a[3])},${a[2] * a[3] + bb[2] * (1 - a[3])})`;
    const L1 = lum(fg), L2 = lum(bg), cr = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
    const fs = parseFloat(cs.fontSize), large = fs >= 24 || (fs >= 18.66 && +cs.fontWeight >= 700);
    if (cr < (large ? 3 : 4.5)) lows.add(nom(el) + " “" + el.textContent.trim().slice(0, 18) + "” " + cr.toFixed(1));
  });
  [...lows].slice(0, 3).forEach((b) => f.push("CONTRAST " + b));
  // Header and footer links, to check elsewhere.
  const links = [...document.querySelectorAll("header a[href], .site-header a[href], footer a[href], .site-footer a[href]")].map((a) => a.href).filter((h) => h.startsWith(location.origin) && !/wp-admin|wp-login|#$/.test(h) && !(h.includes("#") && h.split("#")[0] === location.href.split("#")[0]));
  return { f, enl: [...new Set(links)] };
}

// Self-test: a deliberately broken page must raise the expected failures and a clean page must raise none.
if (process.argv[2] === "--self-test") {
  (async () => {
    const HEAD = '<head><meta name="viewport" content="width=device-width,initial-scale=1"></head>';
    const BAD = `<!doctype html><html lang="en">${HEAD}<body style="margin:0"><main><div style="width:900px;height:10px;background:#eee"></div><p style="color:#cccccc;background:#ffffff">low contrast text</p></main></body></html>`;
    const GOOD = `<!doctype html><html lang="en">${HEAD}<body style="margin:0"><main><h1>A clear title</h1><p>Body text that is long enough to count as real content on this page.</p></main></body></html>`;
    const b = await chromium.launch();
    const pg = await (await b.newContext({ viewport: { width: 375, height: 700 }, isMobile: true, hasTouch: true })).newPage();
    await pg.setContent(BAD); const bad = (await pg.evaluate(measure)).f;
    await pg.setContent(GOOD); const good = (await pg.evaluate(measure)).f;
    await b.close();
    const need = ["HORIZONTAL OVERFLOW", "EMPTY MAIN", "NO H1", "CONTRAST"];
    const missing = need.filter((n) => !bad.some((x) => x.startsWith(n)));
    if (missing.length || good.length) { console.error(`SELF-TEST quick-review: FAIL (missing: ${missing.join(", ") || "-"}; false positives: ${good.join(" | ") || "-"})`); process.exit(1); }
    console.log("SELF-TEST quick-review: OK");
    process.exit(0);
  })();
} else main();

function main() {
const RESOLVER = (process.env.QUICK_REVIEW_RESOLVER || "").split(",").filter(Boolean).map((x) => x.split("="));
const LAUNCH_RESOLVER = RESOLVER.length ? { args: ["--host-resolver-rules=" + RESOLVER.map(([d, ip]) => `MAP ${d} ${ip}`).join(", ")] } : null;
const base = (process.argv[2] || "").replace(/\/$/, "");
if (!base) { console.error("Usage: node quick-review.cjs <url> [routes]"); process.exit(1); }
const HTTP_AUTH = process.env.QUICK_REVIEW_HTTP_USER ? { httpCredentials: { username: process.env.QUICK_REVIEW_HTTP_USER, password: process.env.QUICK_REVIEW_HTTP_PASSWORD || "" } } : {};
const STORAGE = process.env.QUICK_REVIEW_STORAGE ? { storageState: process.env.QUICK_REVIEW_STORAGE } : {};

const PROFILES = [
  { n: "iPhone", engine: webkit, ctx: { ...devices["iPhone 13"] } },
  { n: "320", engine: chromium, ctx: { viewport: { width: 320, height: 640 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, userAgent: devices["iPhone SE"].userAgent } },
  { n: "1440", engine: chromium, ctx: { viewport: { width: 1440, height: 900 } } },
];

async function getRoutes(req) {
  if (process.argv[3]) return process.argv[3].split(",").map((s) => s.trim()).filter(Boolean);
  const out = new Set(["/"]);
  const read = async (u) => { try { const r = await req.get(u, { timeout: 30000 }); return r.ok() ? await r.text() : ""; } catch { return ""; } };
  let xml = await read(base + "/sitemap_index.xml"); if (!xml) xml = await read(base + "/wp-sitemap.xml"); if (!xml) xml = await read(base + "/sitemap.xml");
  const locs = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  const children = locs.filter((l) => /\.xml/.test(l));
  for (const h of children.slice(0, 12)) {
    const x = await read(h);
    [...x.matchAll(/<loc>([^<]+)<\/loc>/g)].slice(0, 4).forEach((m) => { try { out.add(new URL(m[1]).pathname); } catch {} });
  }
  locs.filter((l) => !/\.xml/.test(l)).slice(0, 20).forEach((l) => { try { out.add(new URL(l).pathname); } catch {} });
  return [...out];
}

(async () => {
  const failures = [];
  const thirdParty = new Set();
  let links = new Set();
  const routeList = [];
  for (const profile of PROFILES) {
    // Without WebKit installed it carries on with Chromium emulating the iPhone (with a notice):
    // a touch review in Chromium is better than none.
    let nav;
    try { nav = LAUNCH_RESOLVER ? await chromium.launch(LAUNCH_RESOLVER) : await profile.engine.launch(); } catch (e) {
      if (profile.engine === chromium) throw e;
      console.log(`NOTICE: ${profile.n} without WebKit (npx playwright install webkit); using Chromium.`);
      nav = await chromium.launch();
    }
    const ctx = await nav.newContext({ ...profile.ctx, bypassCSP: true, ...(LAUNCH_RESOLVER ? { ignoreHTTPSErrors: true } : {}), ...STORAGE, ...HTTP_AUTH });
    await ctx.route("**/*", (r) => r.continue({ headers: { ...r.request().headers(), "cache-control": "no-cache", pragma: "no-cache" } }));
    if (!routeList.length) { routeList.push(...(await getRoutes(ctx.request))); routeList.push("/this-does-not-exist-" + Date.now() + "/"); }
    const pg = await ctx.newPage();
    let errs = [];
    // WebKit security notice when a Cloudflare Turnstile iframe tries to read the page that contains it: it comes from
    // Cloudflare, not from the site, and Turnstile works anyway. Counted apart as a third-party note, not as a failure.
    pg.on("pageerror", (e) => { if (/challenges\.cloudflare\.com.*accessing a frame/i.test(e.message)) { thirdParty.add("Turnstile (Cloudflare): cross-origin iframe notice on " + profile.n); return; } errs.push("JS " + e.message.slice(0, 80)); });
    for (const route of routeList) {
      errs = [];
      const sep = route.includes("?") ? "&" : "?";
      let r;
      try { r = await pg.goto(base + route + sep + "nc=" + Date.now(), { waitUntil: "load", timeout: 60000 }); } catch (e) { failures.push(`[${profile.n}] ${route}: does not load (${e.message.slice(0, 50)})`); continue; }
      const st = r ? r.status() : 0;
      if (st === 403 && /confirm you are human|captcha|challenge/i.test(await pg.content())) { console.log("BLOCKED by anti-bots on " + route + ": repeat with --mcp in an already open tab."); await nav.close(); process.exit(2); }
      const is404 = route.startsWith("/this-does-not-exist-");
      if (is404 && st !== 404) failures.push(`[${profile.n}] the 404 returns ${st}`);
      if (!is404 && st >= 400) failures.push(`[${profile.n}] ${route}: HTTP ${st}`);
      await pg.evaluate(async () => { for (let y = 0; y < document.body.scrollHeight; y += 600) { window.scrollTo(0, y); await new Promise((s) => setTimeout(s, 80)); } window.scrollTo(0, 0); });
      await pg.waitForTimeout(600);
      const m = await pg.evaluate(measure);
      m.f.forEach((x) => failures.push(`[${profile.n}] ${is404 ? "404" : route}: ${x}`));
      errs.forEach((x) => failures.push(`[${profile.n}] ${route}: ${x}`));
      m.enl.forEach((h) => links.add(h));
    }
    await nav.close();
  }
  // HTTP status of every header and footer link (menus that lead to a 404 or to another domain).
  const nav = await chromium.launch(); const ctx = await nav.newContext({ ...STORAGE, ...HTTP_AUTH });
  const list = [...links];
  for (let i = 0; i < list.length; i += 6) {
    await Promise.all(list.slice(i, i + 6).map(async (h) => {
      try { const r = await ctx.request.get(h, { timeout: 40000, maxRedirects: 5 }); const end = r.url(); if (r.status() >= 400) failures.push(`LINK ${h.replace(base, "")} gives ${r.status()}`); else if (!end.startsWith(base)) failures.push(`LINK ${h.replace(base, "")} ends on another domain: ${end.slice(0, 60)}`); } catch (e) { failures.push(`LINK ${h.replace(base, "")} no response`); }
    }));
  }
  await nav.close();
  console.log(`Routes: ${routeList.length} x ${PROFILES.length} profiles - menu/footer links: ${list.length}`);
  if (thirdParty.size) [...thirdParty].forEach((x) => console.log("NOTE third party (not a failure): " + x));
  if (!failures.length) { console.log("OK: 0 failures"); process.exit(0); }
  console.log(failures.length + " failures:"); [...new Set(failures)].forEach((x) => console.log(" - " + x));
  process.exit(1);
})();
}
