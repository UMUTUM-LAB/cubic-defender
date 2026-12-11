#!/usr/bin/env python3
"""Produit toute la documentation : Word (.docx), PDF, PowerPoint et diagrammes UML.

    python3 docs/outils/construire.py [--sortie DOSSIER] [--sans-pdf]

Le nom du produit et les remplacements éventuels viennent de docs/produit.json.
Outils nécessaires : pandoc, soffice (LibreOffice), python-docx, python-pptx,
node + playwright (Chromium) pour les PDF et les PNG des diagrammes.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

OUTILS = Path(__file__).resolve().parent
DOCS = OUTILS.parent
RACINE = DOCS.parent
P = json.loads((DOCS / "produit.json").read_text(encoding="utf-8"))
REMPL = P.get("remplacements", {})
NODE_PATH = os.environ.get("NODE_PATH", "") + os.pathsep + "/opt/node22/lib/node_modules"

DOCUMENTS = [
    # (source, nom de sortie, numéroter les sections)
    ("manuel-utilisateur.md", "01-Mode-d-emploi", False),
    ("installation.md", "02-Guide-d-installation", False),
    ("rapport-tests-pentest.md", "04-Rapport-de-tests-et-pentest", True),
    ("architecture.md", "05-Architecture-technique", True),
    ("uml/README.md", "06-Dossier-UML", False),
    ("confidentialite.md", "07-Politique-de-confidentialite", False),
    ("../CHANGELOG.md", "08-Journal-des-modifications", False),
    ("../SECURITY.md", "09-Politique-de-securite", False),
]


def remplacer(texte):
    for a, b in REMPL.items():
        texte = texte.replace(a, b)
    return texte


def run(cmd, **kw):
    print("  $", " ".join(str(c) for c in cmd))
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def diagrammes(sortie):
    print("Diagrammes UML")
    uml = DOCS / "uml"
    run([sys.executable, uml / "generer_uml.py", uml])
    for f in list(uml.glob("*.svg")) + list(uml.glob("*.puml")):
        f.write_text(remplacer(f.read_text(encoding="utf-8")), encoding="utf-8")
    run(["node", OUTILS / "svg_en_png.js", "2", *sorted(uml.glob("*.svg"))], env={**os.environ, "NODE_PATH": NODE_PATH})
    d = sortie / "uml"
    d.mkdir(parents=True, exist_ok=True)
    for f in uml.iterdir():
        if f.suffix in (".svg", ".png", ".puml"):
            shutil.copy2(f, d / f.name)


def gabarit_word(tmp):
    """Gabarit Word : polices, couleurs des titres, marges."""
    from docx import Document
    from docx.shared import Pt, RGBColor, Cm
    ref = tmp / "reference.docx"
    subprocess.run(["pandoc", "-o", str(ref), "--print-default-data-file", "reference.docx"], check=True)
    doc = Document(ref)
    marine, accent = RGBColor(0x0F, 0x1E, 0x46), RGBColor(0x2F, 0x5B, 0xE0)
    for name, size, color, bold in [("Normal", 10.5, None, False), ("Body Text", 10.5, None, False), ("First Paragraph", 10.5, None, False),
                                    ("Title", 26, marine, True), ("Subtitle", 13, accent, False), ("Author", 11, None, False),
                                    ("Heading 1", 17, marine, True), ("Heading 2", 13.5, accent, True), ("Heading 3", 11.5, marine, True),
                                    ("Compact", 10.5, None, False), ("Source Code", 9, None, False)]:
        try:
            st = doc.styles[name]
        except KeyError:
            continue
        st.font.name = "Consolas" if name == "Source Code" else "Arial"
        st.font.size = Pt(size)
        if color:
            st.font.color.rgb = color
        st.font.bold = bold
    for s in doc.sections:
        s.left_margin = s.right_margin = Cm(2.2)
        s.top_margin = s.bottom_margin = Cm(2.0)
    doc.save(ref)
    return ref


def finir_word(chemin):
    """Bordures des tableaux, en-têtes colorés, mise à jour de la table des matières à l'ouverture."""
    from docx import Document
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    doc = Document(chemin)
    for t in doc.tables:
        tblPr = t._tbl.tblPr
        b = OxmlElement("w:tblBorders")
        for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
            e = OxmlElement(f"w:{side}")
            e.set(qn("w:val"), "single"); e.set(qn("w:sz"), "4"); e.set(qn("w:color"), "C7D2FE")
            b.append(e)
        tblPr.append(b)
        if t.rows:
            for c in t.rows[0].cells:
                tcPr = c._tc.get_or_add_tcPr()
                sh = OxmlElement("w:shd"); sh.set(qn("w:val"), "clear"); sh.set(qn("w:fill"), "E0E7FF")
                tcPr.append(sh)
                for p in c.paragraphs:
                    for r in p.runs:
                        r.bold = True
    settings = doc.settings.element
    u = OxmlElement("w:updateFields"); u.set(qn("w:val"), "true")
    settings.append(u)
    # pied de page : nom du produit et numéro de page
    for s in doc.sections:
        p = s.footer.paragraphs[0]
        p.text = f"{P['nom']} · {P['createur']} · "
        r = p.add_run()
        for typ, txt in (("begin", None), (None, "PAGE"), ("end", None)):
            if typ:
                fc = OxmlElement("w:fldChar"); fc.set(qn("w:fldCharType"), typ); r._r.append(fc)
            else:
                it = OxmlElement("w:instrText"); it.text = txt; r._r.append(it)
    doc.save(chemin)


CSS = """
@page { size: A4; margin: 18mm 17mm 20mm 17mm; }
body { font-family: Arial, 'Liberation Sans', sans-serif; font-size: 10.5pt; color: #0f172a; line-height: 1.45; }
header#title-block-header { border-bottom: 3px solid #4f7cff; padding: 40mm 0 10mm; margin-bottom: 8mm; page-break-after: always; }
h1.title { font-size: 30pt; color: #0f1e46; margin: 0 0 4mm; }
p.subtitle { font-size: 14pt; color: #2f5be0; margin: 0 0 10mm; }
p.author { font-size: 11pt; color: #475569; }
nav#TOC { page-break-after: always; }
#toc-title { font-size: 17pt; color: #0f1e46; border: none; }
nav#TOC ul { list-style: none; padding-left: 5mm; } nav#TOC > ul { padding-left: 0; }
nav#TOC a { color: #0f172a; text-decoration: none; } nav#TOC li { margin: 1.2mm 0; }
h1 { font-size: 17pt; color: #0f1e46; border-bottom: 1px solid #c7d2fe; padding-bottom: 1.5mm; margin-top: 9mm; page-break-after: avoid; }
h2 { font-size: 13pt; color: #2f5be0; margin-top: 6mm; page-break-after: avoid; }
h3 { font-size: 11pt; color: #0f1e46; page-break-after: avoid; }
span.header-section-number { color: #4f7cff; margin-right: 2mm; }
table { border-collapse: collapse; width: 100%; margin: 3mm 0; font-size: 9.3pt; page-break-inside: auto; }
th { background: #e0e7ff; text-align: left; } th, td { border: 1px solid #c7d2fe; padding: 1.6mm 2mm; vertical-align: top; }
tr { page-break-inside: avoid; }
img { max-width: 100%; border: 1px solid #e2e8f0; border-radius: 2mm; }
figure { margin: 3mm 0; text-align: center; page-break-inside: avoid; }
figcaption { font-size: 9pt; color: #64748b; margin-top: 1mm; }
td img { max-width: 100%; }
code { font-family: Consolas, 'DejaVu Sans Mono', monospace; font-size: 9pt; background: #f1f5f9; padding: 0 1mm; border-radius: 1mm; }
pre { background: #0f172a; color: #e2e8f0; padding: 3mm; border-radius: 2mm; white-space: pre-wrap; font-size: 8.6pt; page-break-inside: avoid; }
pre code { background: none; color: inherit; }
blockquote { border-left: 3px solid #4f7cff; background: #eef2ff; margin: 3mm 0; padding: 2mm 4mm; }
a { color: #2f5be0; }
"""
CSS_PAYSAGE = "@page { size: A4 landscape; margin: 12mm; } img { max-height: 148mm; max-width: 100%; width: auto; } figcaption { display: none; } h1 { page-break-before: always; } header#title-block-header { padding-top: 25mm; }"

PDF_JS = r"""
const { chromium } = require('playwright');
(async () => {
  const [html, pdf, nom] = process.argv.slice(2);
  const b = await chromium.launch();
  const p = await b.newPage();
  await p.goto('file://' + html, { waitUntil: 'networkidle' });
  await p.pdf({ path: pdf, preferCSSPageSize: true, printBackground: true, displayHeaderFooter: true,
    headerTemplate: '<span></span>',
    footerTemplate: `<div style="font-size:7.5pt;color:#64748b;width:100%;padding:0 17mm;display:flex;justify-content:space-between;font-family:Arial"><span>${nom}</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>` });
  await b.close();
})();
"""


def documents(sortie, tmp, ref, pdf):
    for src, nom, numeroter in DOCUMENTS:
        chemin = (DOCS / src).resolve()
        print(f"{nom}  ({src})")
        texte = remplacer(chemin.read_text(encoding="utf-8"))
        if not texte.startswith("---"):
            # CHANGELOG, SECURITY : titre de premier niveau → page de titre
            m = re.match(r"# (.+)\n", texte)
            titre = m.group(1) if m else nom
            texte = f'---\ntitle: "{titre}"\nsubtitle: "{P["nom"]} {P["version"]}"\nauthor: "{P["createur"]}"\nlang: fr\n---\n' + texte[m.end():] if m else texte
            texte = re.sub(r"^## ", "# ", texte, flags=re.M)
        # Images d'un tableau (thèmes) : largeur fixe dans Word.
        texte_docx = re.sub(r"\| !\[\]\(([^)]+)\) ", r"| ![](\1){width=1.9in} ", texte)
        md = tmp / (nom + ".md")
        md.write_text(texte_docx, encoding="utf-8")
        opts = ["--toc", "--toc-depth=2", "--metadata", "toc-title=Sommaire"] if src not in ("uml/README.md", "../SECURITY.md") else []
        if numeroter:
            opts.append("--number-sections")
        res = f"--resource-path={chemin.parent}"
        docx = sortie / f"{nom}.docx"
        run(["pandoc", md, "-o", docx, f"--reference-doc={ref}", res, *opts])
        finir_word(docx)
        if pdf:
            css = tmp / f"{nom}.css"
            css.write_text(CSS + (CSS_PAYSAGE if src == "uml/README.md" else ""), encoding="utf-8")
            md.write_text(texte, encoding="utf-8")
            html = tmp / f"{nom}.html"
            run(["pandoc", md, "-s", "-o", html, res, "--embed-resources", f"--css={css}", "--metadata", "lang=fr", *opts])
            run(["node", tmp / "pdf.js", html, sortie / f"{nom}.pdf", f"{P['nom']} · {P['createur']}"],
                env={**os.environ, "NODE_PATH": NODE_PATH})


def diaporama(sortie, pdf):
    print("Présentation")
    pptx = sortie / "03-Presentation.pptx"
    run([sys.executable, OUTILS / "presentation.py", pptx])
    if REMPL:
        from pptx import Presentation
        prs = Presentation(pptx)
        for slide in prs.slides:
            for sh in slide.shapes:
                if sh.has_text_frame:
                    for para in sh.text_frame.paragraphs:
                        for r in para.runs:
                            r.text = remplacer(r.text)
        prs.save(pptx)
    if pdf:
        run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", sortie, pptx], stdout=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sortie", default=str(DOCS / "_production"))
    ap.add_argument("--sans-pdf", action="store_true")
    a = ap.parse_args()
    sortie = Path(a.sortie).resolve()
    sortie.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        (tmp / "pdf.js").write_text(PDF_JS, encoding="utf-8")
        diagrammes(sortie)
        ref = gabarit_word(tmp)
        documents(sortie, tmp, ref, not a.sans_pdf)
        diaporama(sortie, not a.sans_pdf)
    print("Terminé :", sortie)


if __name__ == "__main__":
    main()
