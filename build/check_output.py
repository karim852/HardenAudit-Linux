"""Check one HardenAudit for Linux results folder (used by CI).

Usage: python3 build/check_output.py <results folder>
Fails when the JSON does not parse, the CSV has no UTF-8 BOM, the HTML still holds a template
placeholder, a finding misses its audit fields, a finding ID is duplicated, or HA_DEBUG=1
recorded awk errors.
"""
import json, pathlib, sys

out = pathlib.Path(sys.argv[1])
bad = []
js = sorted(out.glob("*_data.json"))
if len(js) != 1:
    sys.exit(f"expected one *_data.json in {out}, found {len(js)}")
data = json.loads(js[0].read_text(encoding="utf-8-sig"))
html = js[0].with_name(js[0].name.replace("_data.json", ".html"))
csv = js[0].with_name(js[0].name.replace("_data.json", "_findings.csv"))
for f in (html, csv):
    if not f.exists(): bad.append(f"missing {f.name}")
if csv.exists() and not csv.read_bytes().startswith(b"\xef\xbb\xbf"): bad.append("CSV without UTF-8 BOM")
if html.exists():
    h = html.read_text(encoding="utf-8")
    for p in ("/*__REPORT_DATA__*/", "/*__FONT_FACE__*/"):
        if p in h: bad.append(f"placeholder {p} left in the HTML")
findings = data.get("findings") or []
ids = [f.get("ID") for f in findings]
dup = sorted({i for i in ids if ids.count(i) > 1})
if dup: bad.append(f"duplicate finding IDs {dup}")
for f in findings:
    if f.get("Severity") in ("Critical", "High", "Medium", "Low"):
        miss = [k for k in ("Risk", "Recommendation", "Reference", "Evidence") if not f.get(k)]
        if miss: bad.append(f"{f.get('ID')} misses {miss}")
awk = out / "_debug_work" / "awk-errors.txt"
if awk.exists() and awk.read_text(errors="replace").strip():
    bad.append("awk errors:\n" + awk.read_text(errors="replace")[:2000])
print(f"{js[0].name}: {len(findings)} findings, tool {data.get('meta', {}).get('toolVersion')}")
for b in bad: print("FAIL", b)
sys.exit(1 if bad else 0)
