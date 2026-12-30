"""Extract screenshots from a .docx in document order, each labelled with the nearest preceding text."""
import re
import zipfile
from pathlib import Path


def extract_images(docx_path, out_dir) -> list[dict]:
    docx_path, out_dir = Path(docx_path), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    z = zipfile.ZipFile(docx_path)
    rels = {}
    if "word/_rels/document.xml.rels" in z.namelist():
        r = z.read("word/_rels/document.xml.rels").decode("utf-8", "ignore")
        for m in re.finditer(r'<Relationship\s[^>]*Id="([^"]+)"[^>]*Target="([^"]+)"', r):
            rels[m.group(1)] = m.group(2)
        for m in re.finditer(r'<Relationship\s[^>]*Target="([^"]+)"[^>]*Id="([^"]+)"', r):
            rels.setdefault(m.group(2), m.group(1))
    doc = z.read("word/document.xml").decode("utf-8", "ignore")
    items, label, n = [], "", 0
    for p in re.finditer(r"<w:p[ >].*?</w:p>", doc, re.S):
        body = p.group(0)
        text = "".join(re.findall(r"<w:t(?:\s[^>]*)?>([^<]*)</w:t>", body)).strip()
        embeds = re.findall(r'r:embed="([^"]+)"', body)
        if text:
            label = text
        for rid in embeds:
            target = rels.get(rid)
            if not target:
                continue
            member = "word/" + target.lstrip("/") if not target.startswith("word/") else target
            member = member.replace("word/../", "")
            if member not in z.namelist():
                continue
            n += 1
            name = f"image{n}{Path(member).suffix.lower()}"
            (out_dir / name).write_bytes(z.read(member))
            items.append({"index": n, "file": str(out_dir / name), "name": name, "label": label, "source": member})
    return items
