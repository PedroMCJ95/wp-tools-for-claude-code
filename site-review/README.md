# site-review

Playwright scripts for a review of a WordPress (or any) site before launch, or before telling someone it is ready to look at. The golden rule: the evidence is the rendered site, not the CSS you read. Every point is closed with a screenshot, a measurement or a `curl`, never with "it should be fine".

## Setup

Playwright is a peer/dev dependency. In your project:

```bash
npm i -D playwright
npx playwright install chromium webkit   # webkit gives real iPhone emulation; without it Chromium is used
```

`common.cjs` finds Playwright in this order: the `PLAYWRIGHT_PATH` environment variable, the `node_modules` of the current directory, the `npx` cache. Routes come from `sitemap.xml`, or pass them by hand, comma separated.

## Scripts

| Script | What it does |
|---|---|
| `node quick-review.cjs <url> [routes]` | The minimum review. Profiles: touch iPhone (WebKit), 320 px touch, and 1440, with no cache. Measures overflow, grids with narrow cards, broken images, giant SVG icons, empty `main` (a 404 without a template), a missing h1, WooCommerce notices with the icon on top of the text, "Uncategorized" in plain sight, no air between sections, AA contrast, JS errors, the HTTP status of every page and of every header and footer link (404 or exit to another domain). Exit 1 on failures, 2 if an anti-bot blocks the browser. `--mcp <url> <routes>` prints a script for a Playwright MCP server that reuses an already open tab. `--self-test` runs it on a broken and a clean page. |
| `node mobile-overflow.cjs <url> [routes] [folder]` | Emulates seven real devices plus 320 px. Finds text that spills out of its button or box, elements past the viewport, clipped text, children that overflow a boxed parent and touch targets under 44 px; saves screenshots when given a folder. `--self-test` available. |
| `node hover.cjs <url> [routes]` | Hovers every link, button, `summary`, field and checkbox and lists those that **change nothing**. Also detects misalignments of 2 to 8 px between left edges of blocks (it ignores elements rotated on purpose). |
| `node seo.cjs <url> [routes]` | Per page: `lang`, `title` (25-62 characters), `description` (110-160), canonical, robots, a single h1, heading jumps, `alt`, Open Graph and Twitter, JSON-LD types (and whether it is broken) and broken internal links. Also checks `robots.txt`, `sitemap.xml` and `llms.txt`. |
| `node screenshots.cjs <url> <folder> [routes]` | Full-page screenshots at 1440 and 390, sliced (ImageMagick `magick`) so they can be reviewed; reports console errors, HTTP >= 400 and horizontal overflow. |
| `sh headers.sh https://example.com [/asset]` | On a live site: cache, compression (br/gzip), CDN, HTTPS, www redirect, a real 404 status and security headers. `--self-test` available. |

Self-tests: `node quick-review.cjs --self-test`, `node mobile-overflow.cjs --self-test`, `sh headers.sh --self-test`.

`quick-review.cjs` environment (all optional): `QUICK_REVIEW_RESOLVER="domain=IP"` (review a migrated site before the DNS switch), `QUICK_REVIEW_STORAGE=<file>` (logged-in session), `QUICK_REVIEW_HTTP_USER` and `QUICK_REVIEW_HTTP_PASSWORD` (a staging site behind basic auth).

What the scripts cannot see and you should do by hand on a phone, with touch: open the menu and check that every level-0 item leads to a page, tap a link in each panel, open Filters and Sort, pick a size and add to the cart. And look at the screenshots: something measured well can still look wrong.

## Review checklist (in this order)

1. **Spacing and glued text.** Headings glued to what is above (`* + h3 { margin-top: 1.5em }`), notes and captions glued to their block, boxes with a huge gap on top (usually a page-level rule such as `.page h2 { margin-top: 2em }` overriding a component's `h2`), reserved `min-height` leaving fixed gaps. Related things together, different groups well separated, same vertical rhythm on every page.
2. **Alignment.** `hover.cjs` lists few-pixel misalignments. Typical causes: a shorthand `padding:` on an element that also carries the container class (it cancels the container's `padding-inline`; use `padding-top`), and a `scroll-snap` carousel with inner padding (fix with an equal `scroll-padding-inline`).
3. **Styles that do not match.** Same role, same style on every page (h1, h2, card titles, primary and secondary buttons). Dark buttons with a shadow of the same colour as the background look smudged. "Cousin" components with different shapes for no reason should be unified.
4. **Hover and states.** Everything clickable responds to the mouse. Put hovers inside `@media (hover: hover)` so they do not stick on mobile, with a short `transition` (0.15-0.2 s), and style `:active` and `:focus-visible`. Check contrast **in the hover state**, not only at rest.
5. **Mobile (390 and 360 px).** No horizontal overflow, touch targets of at least 44 px, two-column tables with the first column in `auto`, button rows that wrap (`flex-wrap: wrap; gap`), carousels that show the next item peeking.
6. **Contrast.** Body text at least 4.5:1; large text, icons and borders at least 3:1. Gradient buttons are measured against each gradient stop.
7. **SEO.** `seo.cjs` without PROBLEMS on indexable pages, unique titles and descriptions, absolute `canonical`, `noindex` on thank-you pages and the 404, a `sitemap.xml` with only indexable pages that `robots.txt` points to, JSON-LD that matches the content (FAQPage only if the questions are visible), images with a useful `alt`, `width` and `height`.
8. **GEO (AI search).** `llms.txt` with citable facts (what it is, who it is for, price, links); `robots.txt` not blocking AI crawlers unless that is wanted; direct answers on the page itself; any contact address you publish must really exist.
9. **Speed and cache.** Hashed assets with `Cache-Control: max-age=31536000, immutable`; HTML with `no-cache` (revalidate with ETag); br or gzip; `woff2` fonts with `preload` for the two critical ones only; WebP or AVIF with `srcset`. A static site has no "cache plugin": the cache is headers and the CDN. On WordPress, use the cache plugin that fits the host and purge it when you change plugins.
10. **Legal and forms.** Test the cookie banner on EVERY page (reject = no requests to the third party; accept = they load; the footer link reopens it), beware of duplicate `id`s that hide it. Real legal notice, privacy policy, a reject as easy as accept. Forms: visible label, unticked consent, anti-spam, error and success messages, a `noindex` thank-you page.
11. **Brand assets.** Favicon (32 px), `apple-touch-icon` (180 px), manifest icons (192 and 512 px), a 1200x630 OG image, logo in header and footer; look at them at real size.
12. **Production.** Deploy, then `headers.sh`; `seo.cjs` and `screenshots.cjs` against the real URL; a real 404, www and http redirects, a form really tested; with a CDN, check that the new version is served (the hashed CSS name changed).

When you report: first line says whether it is ready to launch and what blocks it; then what was fixed, grouped; then what remains in someone else's hands (mailboxes, passwords, content decisions). No pasted code, only results and evidence.

## License

Apache License 2.0 (see the LICENSE file at the repository root).
