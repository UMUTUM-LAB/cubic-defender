// Génère les icônes à partir de tools/logo.svg (Playwright).
// Usage : node tools/render_logo.js  -> crates/cubic-ui/icons/icon.png, crates/cubic-ui/ui/logo.png, puis
//         python3 tools/make_ico.py pour l'icône Windows.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
(async () => {
  const root = path.join(__dirname, '..');
  const svg = fs.readFileSync(path.join(__dirname, 'logo.svg'), 'utf8');
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 512, height: 512 } });
  // Icône d'application : fond bleu nuit arrondi, logo centré.
  await p.setContent(`<html><body style="margin:0;background:transparent">
    <div style="width:512px;height:512px;border-radius:112px;background:radial-gradient(circle at 50% 42%,#1c2a63,#0c1330 72%);display:grid;place-items:center">
    <div style="width:400px;height:400px">${svg.replace('<svg ', '<svg width="400" height="400" ')}</div></div></body></html>`);
  await p.screenshot({ path: path.join(root, 'crates/cubic-ui/icons/icon.png'), omitBackground: true });
  fs.copyFileSync(path.join(root, 'crates/cubic-ui/icons/icon.png'), path.join(root, 'crates/cubic-ui/ui/logo.png'));
  await b.close();
})();
