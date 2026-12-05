// Full-page screenshots on desktop (1440) and mobile (390) + console errors + horizontal overflow.
// Usage: node screenshots.cjs <base-url> <output-folder> [comma,separated,routes]
const { loadPlaywright, routes } = require("./common.cjs");
const { execSync } = require("child_process");
if (!process.argv[2] || !process.argv[3]) { console.error("Usage: node screenshots.cjs <base-url> <output-folder> [routes]"); process.exit(2); }
const [base, out, list] = [process.argv[2].replace(/\/$/, ""), process.argv[3], process.argv[4]];
(async () => {
  const { chromium } = loadPlaywright();
  const b = await chromium.launch();
  const notes = [];
  for (const [name, w, h, mobile] of [["1440", 1440, 900, false], ["390", 390, 844, true]]) {
    const ctx = await b.newContext({ viewport: { width: w, height: h }, hasTouch: mobile, isMobile: mobile });
    const pg = await ctx.newPage();
    pg.on("console", (m) => ["error", "warning"].includes(m.type()) && notes.push(`${name} console: ${m.text()}`));
    pg.on("pageerror", (e) => notes.push(`${name} pageerror: ${e.message}`));
    for (const u of await routes(pg, base, list)) {
      const r = await pg.goto(base + u, { waitUntil: "networkidle" });
      if (!r || r.status() >= 400) notes.push(`${name} ${u} HTTP ${r && r.status()}`);
      await pg.waitForTimeout(600);
      const slug = (u.replace(/\/$/, "").replace(/^\//, "") || "home").replace(/[\/.]/g, "_");
      const f = `${out}/${slug}-${name}.png`;
      await pg.screenshot({ path: f, fullPage: true });
      const [sw, iw] = await pg.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
      if (sw > iw) notes.push(`${name} ${u}: horizontal overflow ${sw}px > ${iw}px`);
      // Slices the page so it can be reviewed: desktop in 1000 px chunks, mobile in 1600 px chunks joined in one strip.
      try {
        if (mobile) execSync(`magick "${f}" -crop 390x1600 +repage "${out}/t-${slug}-%02d.png" && magick "${out}"/t-${slug}-*.png -background white -splice 12x0 +append "${out}/mobile-${slug}.png" && rm "${out}"/t-${slug}-*.png`);
        else execSync(`magick "${f}" -crop 1440x1000 +repage -resize 1100x "${out}/desktop-${slug}-%02d.png"`);
      } catch (e) { notes.push("ImageMagick not available: look at the full PNG files"); }
    }
    await ctx.close();
  }
  await b.close();
  console.log(notes.length ? notes.join("\n") : "No console errors, no HTTP >= 400 and no overflow.");
})();
