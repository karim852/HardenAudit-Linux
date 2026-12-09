"""Build the demo report of docs/demo from its FICTIONAL data file.

Usage: python3 build/make_demo.py
Reads  docs/demo/hardenaudit-linux_SRV-WEB-01_demo_data.json (fictional host SRV-WEB-01, client-a.local)
Writes docs/demo/hardenaudit-linux_SRV-WEB-01_demo.html and ..._demo_findings.csv, the same way
lib/report.sh does (DM Sans embedded, data in the report-data block with "<" escaped).
Run it again after a change to assets/report-template-linux.html.
"""
import base64, csv, io, json, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo"
DATA = DEMO / "hardenaudit-linux_SRV-WEB-01_demo_data.json"
FONTS = ROOT / "assets" / "fonts"
EXT = ("U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,"
       "U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF")
LAT = ("U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,"
       "U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD")

def face(file, rng):
    b64 = base64.b64encode((FONTS / file).read_bytes()).decode()
    return ("@font-face { font-family: 'DM Sans'; font-style: normal; font-display: swap; font-weight: 100 1000; "
            f"src: url(data:font/woff2;base64,{b64}) format('woff2'); unicode-range: {rng}; }}\n")

data = json.loads(DATA.read_text(encoding="utf-8"))
assert data["meta"].get("demo") is True, "the demo data must be flagged meta.demo = true"
payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
font = face("dm-sans-latin-ext-wght-normal.woff2", EXT) + face("dm-sans-latin-wght-normal.woff2", LAT)
tpl = (ROOT / "assets" / "report-template-linux.html").read_text(encoding="utf-8")
assert tpl.count("/*__FONT_FACE__*/") == 1 and tpl.count("/*__REPORT_DATA__*/") == 1
html = tpl.replace("/*__FONT_FACE__*/", font).replace("/*__REPORT_DATA__*/", payload)
(DEMO / "hardenaudit-linux_SRV-WEB-01_demo.html").write_text(html, encoding="utf-8")

cols = ["ID", "Category", "Name", "Severity", "TestResult", "Result", "Recommended", "Risk", "Recommendation", "Reference", "Evidence"]
buf = io.StringIO()
w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
w.writerow(cols)
for f in data["findings"]:
    w.writerow([str(f.get(c, "")) for c in cols])
(DEMO / "hardenaudit-linux_SRV-WEB-01_demo_findings.csv").write_text("﻿" + buf.getvalue(), encoding="utf-8")
print("written", DEMO / "hardenaudit-linux_SRV-WEB-01_demo.html", "and the findings CSV")
