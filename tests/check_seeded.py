"""Checks the outputs of tests/seeded_run.sh. Usage: python3 tests/check_seeded.py <out dir>"""
import json, pathlib, re, sys

out = pathlib.Path(sys.argv[1])
bad, n = [], 0
def check(name, cond, info=""):
    global n
    n += 1
    if not cond: bad.append(f"{name}  {str(info)[:300]}")

js = sorted(out.glob("*_data.json"))
if len(js) != 1: sys.exit(f"expected one *_data.json in {out}, found {len(js)}")
data = json.loads(js[0].read_text(encoding="utf-8"))
inv = data["inventory"]
F = {f["ID"]: f for f in data["findings"]}
secret = (out / "secret.txt").read_text().strip()
for f in sorted(out.iterdir()):
    if f.is_file() and f.name != "secret.txt":
        check(f"secret not in {f.name}", secret not in f.read_text(encoding="utf-8", errors="replace"))

# structure not damaged by an account named like a key
for k in ("system", "accounts", "ports", "software", "updates", "perms", "logging", "processes", "apps", "cis"):
    check(f"inventory key {k}", k in inv, list(inv))
check("Severity vocabulary", {f["Severity"] for f in F.values()} <= {"Critical", "High", "Medium", "Low", "Passed", "Info"})

def strings(v):
    if isinstance(v, dict):
        for x in v.values(): yield from strings(x)
    elif isinstance(v, list):
        for x in v: yield from strings(x)
    elif isinstance(v, str): yield v
leaks = [s for s in strings(data) if re.search(r"(?<![A-Za-z0-9_-])aliceseed(?![A-Za-z0-9_-])", s)]
check("account name pseudonymized everywhere", not leaks, leaks[:3])
csv = js[0].with_name(js[0].name.replace("_data.json", "_findings.csv")).read_text(encoding="utf-8-sig")
check("account name not in the CSV", not re.search(r"(?<![A-Za-z0-9_-])aliceseed(?![A-Za-z0-9_-])", csv))

check("administrator through a custom group", "group devopsseed" in F["HA-1001"]["Result"], F["HA-1001"]["Result"])
check("ssh -i is not a reverse shell", "ssh -i" not in F["HA-2201"]["Result"], F["HA-2201"]["Result"])
cmd = [p["CommandLine"] for p in inv["processes"]["list"]]
check("command line kept, secret masked", any("sshpass -p *** ssh root@10.0.0.5" in c and "curl -u admin:***" in c for c in cmd), [c for c in cmd if "sshpass" in c])
if inv["perms"]["scanned"]:
    paths = [s["Path"] for s in inv["perms"]["suid"]]
    check("container layers not mixed with the host", not any("ha_layer_suid" in p for p in paths), paths[:5])
    check("cut world-writable list is announced", any("20,000" in str(e) for e in data["errors"]), data["errors"])
    check("SGID file reviewed", any(s["Path"].endswith("/ha_sgid_seed") for s in inv["perms"]["suid"]), len(inv["perms"]["suid"]))
if inv["logging"]["coverageSource"]:
    check("sshd-session failures counted", "203.0.113.77 (" in F["HA-5011"]["Result"], F["HA-5011"]["Result"])
check("auditd not invented", inv["logging"]["auditd"]["active"] or not any(a["Product"] == "auditd" and a["Status"] == "Running" for a in inv["logging"]["agents"]))

print("HA-4005:", F["HA-4005"]["Result"][:400])   # shown so that a standard SGID program missing from the list is noticed
print(f"{js[0].name}: {n} checks, {len(bad)} failed")
for b in bad: print("FAIL", b)
sys.exit(1 if bad else 0)
