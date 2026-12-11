// Convertit des SVG en PNG avec Chromium (Playwright). Usage : node svg_en_png.js echelle a.svg b.svg ...
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
(async () => {
  const [scale, ...files] = process.argv.slice(2);
  const browser = await chromium.launch();
  for (const f of files) {
    const svg = fs.readFileSync(f, 'utf8');
    const w = +svg.match(/width="(\d+)"/)[1], h = +svg.match(/height="(\d+)"/)[1];
    const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: +scale });
    await page.setContent(`<html><body style="margin:0">${svg}</body></html>`);
    await page.screenshot({ path: f.replace(/\.svg$/, '.png'), clip: { x: 0, y: 0, width: w, height: h } });
    await page.close();
  }
  await browser.close();
})();
