<p align="center">
  <img src="docs/banner.jpg" alt="HardenAudit: Linux security hardening and audit toolkit" width="100%">
</p>

<p align="center">
<img src="https://img.shields.io/badge/Shell-POSIX_sh_+_awk-3b82f6?style=flat-square&logo=gnubash&logoColor=white">
<img src="https://img.shields.io/badge/Platform-Linux-0ea5e9?style=flat-square&logo=linux&logoColor=white">
<img src="https://img.shields.io/badge/Findings-75-ef4444?style=flat-square">
<img src="https://img.shields.io/badge/CIS_checks-~140-f59e0b?style=flat-square">
<img src="https://img.shields.io/badge/Baseline-Lynis_3.1.8-a855f7?style=flat-square">
<img src="https://img.shields.io/badge/Mode-Read--only-22c55e?style=flat-square">
<img src="https://img.shields.io/badge/Install-Nothing-22c55e?style=flat-square">
<a href="../../actions/workflows/ci.yml"><img src="../../actions/workflows/ci.yml/badge.svg"></a>
<a href="docs/demo"><img src="https://img.shields.io/badge/Demo-Report-ff9a3c?style=flat-square"></a>
<img src="https://img.shields.io/badge/License-MIT-6b7280?style=flat-square">
<a href="https://ko-fi.com/k0r1m"><img src="https://img.shields.io/badge/Ko--fi-Support-FF5E5B?style=flat-square&logo=kofi&logoColor=white"></a>
</p>

<p align="center">
  <img src="docs/hardenaudit-report.gif" alt="HardenAudit for Linux report" width="100%">
  <br><sub>A real run, pseudonymized: numbers count up, the highlight slides between views,
  findings cascade in and the detail window springs open.</sub>
</p>

---

Copy one folder to a Linux server, run one command, and get a full hardening audit of the
host: the **Lynis baseline** (unmodified), about **140 CIS-style checks** in the 7 CIS
sections, and **75 extended findings** on accounts and sudo, **password policy and `chage`**,
AD / LDAP / FreeIPA clients, **running processes**, listening ports against the firewall,
**containers, web servers and databases**, TLS certificates, updates, **end-of-life OS and
runtimes**, file permissions, and log forwarding to the SIEM.

Written in **POSIX `sh` + `awk`**: no bash, no Python, no package to install. It runs the same
on Ubuntu, Debian, RHEL / Rocky / Alma, Fedora, SUSE, Alpine and Arch.

**Read-only.** No setting is changed, nothing is installed, no package index is refreshed.

```sh
sudo sh hardenaudit-linux.sh                # full audit
sudo sh hardenaudit-linux.sh -p             # pseudonymized, mapping kept on site
sudo sh hardenaudit-linux.sh -q --no-lynis  # fast run
```

---

## 📑 Table of contents

- [Installation](#-installation)
- [Running your first audit](#-running-your-first-audit)
- [The console](#-the-console)
- [The report](#-the-report)
- [Demo report](#-demo-report)
- [What is checked](#-what-is-checked)
- [Scores](#-scores)
- [Outputs and pseudonymization](#-outputs-and-pseudonymization)
- [CLI reference](#-cli-reference)
- [Read-only, really](#-read-only-really)
- [Tests](#-tests)
- [Credits](#-credits)
- [Ecosystem](#-ecosystem)

---

## 📦 Installation

### Requirements

| | |
|---|---|
| OS | Ubuntu, Debian, RHEL / Rocky / Alma / CentOS / Oracle Linux, Fedora, SUSE / openSUSE, Alpine, Arch |
| Shell | any POSIX `sh` (dash, BusyBox ash, bash) and any `awk` (gawk, mawk, BusyBox) |
| Rights | root through `sudo` (works without, with reduced checks) |
| Install | none: Lynis 3.1.8 is bundled, unmodified |
| Network | none: the report embeds its font and makes no external call |

### Get it

Download **`HardenAudit-Linux-<version>.tar.gz`** (or `.zip`) from the
[Releases](../../releases) page and check it against `SHA256SUMS.txt`.

```sh
tar xzf HardenAudit-Linux-1.1.1.tar.gz
cd HardenAudit-Linux-1.1.1
sudo sh hardenaudit-linux.sh
```

Or from source:

```sh
git clone https://github.com/karim852/HardenAudit-Linux
cd HardenAudit-Linux
sudo sh hardenaudit-linux.sh
```

On a server without git: copy the folder with `scp`, WinSCP or a USB stick.

---

## 🚀 Running your first audit

1. Run `sudo sh hardenaudit-linux.sh` from the tool folder.
2. Wait 1 to 5 minutes (Lynis takes most of it; it is stopped after `--lynis-timeout`, 120000 s by default).
3. Results go to `HardenAudit_results` next to the tool (or `$HOME/HardenAudit_results` if
   that folder is read-only). On a desktop the report opens in the browser by itself, also under
   `sudo` (it opens in your own session, never as root); on a server, copy the `.html` file to
   your workstation.

> **Only run it on hosts inside your authorized scope.** The outputs describe security
> weaknesses of the host: handle them as confidential.

---

## ⌨️ The console

<p align="center">
  <img src="docs/cli.gif" alt="HardenAudit for Linux console" width="100%">
  <br><sub>A real run with <code>-p</code> (names pseudonymized). The Lynis part is sped up.</sub>
</p>

On a terminal the run is animated: a scanning beam with the elapsed time on the step in progress
(Lynis shows the section it is testing), one line per collector with what it found, then each
category with its counts and its High / Critical findings, and gauges that fill up at the end.
When it finishes, **the report opens in the browser** when there is a desktop.

- POSIX sh: tested with dash (Debian / Ubuntu), bash (RHEL / Rocky / Alma / Fedora / SUSE) and
  BusyBox ash (Alpine). Unicode glyphs when your locale is UTF-8, ASCII otherwise; 24-bit colours
  when the terminal announces them (`COLORTERM`), 256 colours otherwise.
- Plain lines, as before, when the output is not a terminal (pipe, file, `cron`, Ansible), in CI,
  with `TERM=dumb`, `NO_COLOR`, `HA_PLAIN=1` or `--plain`.
- The report opens with `xdg-open`, `gio` or `sensible-browser`; under `sudo` it is opened in the
  desktop session of the user who ran sudo (X11 or Wayland), never as root; WSL opens the Windows
  browser. Not opened with `--no-open` or when there is no desktop (servers).
- `Ctrl+C` stops the run cleanly: the terminal is restored and no partial report is written.

<p align="center">
  <img src="docs/cli.png" alt="End of a run" width="80%">
</p>

---

## 🖥️ The report

<p align="center">
  <img src="docs/summary.jpg" alt="Summary" width="100%">
  <br><sub>Summary: open findings, Lynis baseline, CIS compliance, both scores and the context of the run.</sub>
</p>

<p align="center">
  <img src="docs/summary-dark.jpg" alt="Summary, dark theme" width="100%">
  <br><sub>Summary: open findings, baseline checks, CIS compliance, both scores and the
  context of the run. A red banner appears when the OS is out of support.</sub>
</p>

<p align="center">
  <img src="docs/findings.jpg" alt="Findings" width="49%">
  <img src="docs/finding-detail.jpg" alt="Finding detail" width="49%">
  <br><sub>Findings in audit format, filterable by severity and category; each one opens a
  detail window with result, risk, recommendation, references and expected evidence.</sub>
</p>

<p align="center">
  <img src="docs/accounts.jpg" alt="Accounts" width="49%">
  <img src="docs/cis.jpg" alt="CIS Benchmark" width="49%">
  <br><sub>Inventories (here accounts and sudo rights) and the CIS view with the
  configuration detected for each check.</sub>
</p>

<p align="center">
  <img src="docs/baseline.jpg" alt="Lynis baseline" width="49%">
  <img src="docs/processes.jpg" alt="Processes" width="49%">
  <br><sub>The Lynis results (one row per test) and the running processes with what is flagged.</sub>
</p>

<p align="center">
  <img src="docs/ports.jpg" alt="Open ports" width="49%">
  <img src="docs/logging.jpg" alt="Logging and detection" width="49%">
  <br><sub>Listening ports with process and firewall exposure; logging, auditd, EDR and SIEM coverage.</sub>
</p>

<p align="center">
  <img src="docs/software.jpg" alt="Software" width="49%">
  <img src="docs/mobile.jpg" alt="Phone layout" width="49%">
  <br><sub>Installed software and end of life; the same report on a phone.</sub>
</p>

Every table can be sorted, filtered and exported to CSV; the report prints as a whole or
one section at a time, and works on a phone.

Subtle motion: numbers count up, gauge markers slide to their value, views fade in with
cascading rows, the sidebar highlight slides, the detail window springs open and the
`HA-xxxx` identifier decodes. It switches off by itself with the reader's
*reduce motion* setting and when printing; open the HTML and set `<html data-motion="off">`
to turn it off for good.

---

## 🎬 Demo report

[`docs/demo/`](docs/demo) holds a complete report of a **fictional** server, `SRV-WEB-01` in the
`client-a.local` domain: a web stack left in a bad state on purpose (nginx with TLS 1.0 and
directory listing, PHP 7.4 and PostgreSQL 12 past end of life, Redis without a password, a
privileged Docker container, a crypto miner in `/tmp`, SSSD without certificate checking).

| File | Content |
|---|---|
| [`hardenaudit-linux_SRV-WEB-01_demo.html`](docs/demo/hardenaudit-linux_SRV-WEB-01_demo.html) | the report: download it and open it in a browser |
| [`…_demo_findings.csv`](docs/demo/hardenaudit-linux_SRV-WEB-01_demo_findings.csv) | the findings in audit format |
| [`…_demo_data.json`](docs/demo/hardenaudit-linux_SRV-WEB-01_demo_data.json) | the data behind it |

Every name and address is invented. `python3 build/make_demo.py` rebuilds the HTML and CSV from
the JSON after a change to the report template.

---

## 🔍 What is checked

| Area | Content |
|---|---|
| 🛡️ **Lynis baseline** | Lynis 3.1.8 (CISOfy, GPLv3), run **unmodified**: every executed test with its warning or suggestion, and the Lynis hardening index |
| 📋 **CIS Benchmark** | About 140 built-in checks in the 7 CIS sections (initial setup, services, network, firewall, access control, logging and auditing, maintenance), compliance per section and the detected configuration (sysctl, modules, mounts, SSH, PAM, audit rules, permissions) |
| 👤 **Accounts** | Local accounts, UID 0, administrators (sudo / wheel / sudoers), NOPASSWD rules, inactive accounts, empty passwords, SSH keys, effective SSH server configuration |
| 🔑 **Password policy** | login.defs, useradd defaults, pwquality / cracklib, faillock / tally2, pwhistory, pam_unix (hash, nullok) rated OK / Weak; per account `chage -l` and hash algorithm (yescrypt, SHA-512, MD5, DES…) |
| 🏢 **Directory services** | realmd, SSSD, winbind, nslcd, OpenLDAP client, FreeIPA: who can log on, LDAP without TLS, certificate checking, cached credentials, keytab and sssd.conf permissions, directory groups in sudoers |
| ⚙️ **Processes** | Every running process with user, executable, owning package, unit, container and command line (secrets masked); flags reverse shells, crypto miners, in-memory programs, fake kernel threads, deleted executables, programs in /tmp or home folders, root programs outside the package manager |
| 🧱 **Applications** | Docker / Podman / containerd / LXD / kubelet (TCP API, docker group, privileged containers, mounted sockets); nginx, Apache, lighttpd, Caddy, HAProxy, Tomcat (version banner, TLS, directory listing); PostgreSQL, MySQL / MariaDB, Redis, MongoDB, Elasticsearch, memcached (exposure and authentication); PHP; runtimes; TLS certificates |
| ⏳ **End of life** | OS end of support (extended-support repositories detected) as a banner; runtimes and servers past upstream end of life; age of the running kernel |
| 🌐 **Open ports** | Every listening socket with process, unit and user, and whether the host firewall (ufw, firewalld, nftables, iptables) allows it |
| 📦 **Software & updates** | Packages (dpkg, rpm, apk, pacman, snap, flatpak), xz backdoor, Python 2, OpenSSL 1.x, software outside the package manager; pending and security updates, pending reboot, automatic updates |
| 📁 **Shares & permissions** | Samba, NFS (no_root_squash), sensitive files, writable PATH / systemd / cron locations, world-writable files, SUID / SGID with package ownership, unowned files, home directories |
| 📜 **Logging & detection** | journald / syslog, auditd and 15 key audit areas, detection coverage of key events, about 35 EDR / AV / HIDS / SIEM agents, log forwarding destinations, plain-text secrets in agent configurations |

Secrets are **never copied**: only their presence is reported (`(set, value not copied)`).

---

## 📊 Scores

| Score | Source |
|---|---|
| Baseline | the Lynis hardening index, unchanged method, shown on a 1 to 6 scale: `1 + 5 × index / 100` |
| Extended checks | `1 + 5 × points / (4 × rated checks)` with Passed 4, Low 2, Medium 1, High and Critical 0 |

---

## 📤 Outputs and pseudonymization

| File | Content |
|---|---|
| `hardenaudit-linux_<HOST>_<date>.html` | the report, self-contained, works offline |
| `…_findings.csv` | findings in audit format, UTF-8 with BOM (opens in Excel) |
| `…_data.json` | every collected value |
| `…_lynis-report.dat` | raw Lynis report (not written in pseudonymized mode) |

Files are created with mode 600 and given back to the account that ran `sudo`.
With `-p`, host, domain and user names are replaced; the mapping goes to
`_mapping_KEEP_ON_SITE/`: **it stays with the audited organisation**.

---

## ⌨️ CLI reference

```sh
sudo sh hardenaudit-linux.sh [options]
```

| Option | Effect |
|---|---|
| `-o, --output DIR` | results folder |
| `-s, --stale-days N` | inactivity threshold for accounts (45) |
| `-p, --pseudonymize` | replace names, keep the mapping on site |
| `-q, --quick` | skip the file system scan (world-writable, SUID / SGID, unowned) |
| `--no-lynis` | do not run the Lynis baseline |
| `--lynis-timeout N` | stop Lynis after N seconds (120000) |
| `--assume-host` | audit as a host even when container markers are found |
| `--event-days N` | window for the event coverage (7) |
| `--emit-canary` | write one test event (auth.notice, tag HardenAudit) to check SIEM collection |
| `--no-open` | do not open the report in the browser at the end |
| `--plain` | plain console lines instead of the animated console |

Debug: `sudo HA_DEBUG=1 sh hardenaudit-linux.sh` copies the working files (raw data) to
`HardenAudit_results/_debug_work`; delete them after use.

---

## 🔒 Read-only, really

No configuration change, no installation, no package index refresh (`apt-get -s`, `dnf -C`,
`zypper --no-refresh`). The only writes: the results folder, a private `mktemp` folder deleted
at exit, the Lynis PID file during its run, and one log event with `--emit-canary` on purpose.
The audit's own processes are marked "this audit" and never judged.

---

## 🧪 Tests

| | |
|---|---|
| `tests/run_tests.sh` | unit tests of the collectors and the report writer on crafted input; any shell and any awk (`HA_TEST_AWK="busybox awk"`) |
| `tests/seeded_run.sh <dir>` + `tests/check_seeded.py <dir>` | end to end on a **disposable** machine: seeds accounts, sudo rules, secrets in command lines and SSH guesses, then checks what the audit reports and masks |
| `build/check_output.py <dir>` | JSON parses, CSV has its BOM, no template placeholder left, IDs unique, every failed finding has risk / recommendation / reference / evidence, no awk error recorded with `HA_DEBUG=1` |
| `build/ui_audit.py <report.html>` | Playwright + Chrome: every view, tab, sort, export, print, theme and search, no sideways scroll at 390 / 768 / 1280 px, no JavaScript error |
| `build/readme_gif.py <report.html> <out.gif>` | records the animated GIF shown at the top of this README |
| `build/make_demo.py` | rebuilds the demo report of `docs/demo` from its fictional data |
| `build/make_template.py` | regenerates `assets/report-template-linux.html` from the [Windows template](https://github.com/karim852/HardenAudit-Windows/blob/main/assets/report-template.html) + `build/linux-views.js` |

```sh
python3 build/make_template.py ../HardenAudit-Windows/assets/report-template.html /tmp/linux.html
cmp /tmp/linux.html assets/report-template-linux.html
```

---

## 🙏 Credits

| | Project | Role |
|---|---|---|
| **Lynis** | [CISOfy/lynis](https://github.com/CISOfy/lynis) | the baseline, bundled unmodified (GPLv3, see `lynis/LICENSE`) |
| **CIS Benchmarks** | [cisecurity.org](https://www.cisecurity.org) | the recommendations behind the CIS view |
| **DM Sans** | [Google Fonts](https://fonts.google.com/specimen/DM+Sans) | report font (SIL OFL 1.1) |

---

## 🌐 Ecosystem

| | Tool | Domain |
|---|---|---|
| ☁️ | [**Kumo** 蜘蛛](https://github.com/karim852/KUMO-Domain-Recon-Tool) | domain OSINT & reconnaissance |
| 🕸 | [**Kumo Recon**](https://github.com/karim852/kumo-recon-browser-extension) | browser extension, recon on the site you are on |
| 🌑 | [**Kage** 影](https://github.com/karim852/Kage-DFIR-toolkit) | DFIR host triage |
| 🎯 | [**Kamstrike**](https://github.com/karim852/KAMSTRIKE) | camera, NVR and DVR exploitation |
| 🛡️ | [**HardenAudit** 監査 · Windows](https://github.com/karim852/HardenAudit-Windows) | the same audit for Windows hosts |
| 🐧 | **HardenAudit** 監査 · Linux | hardening audit, you are here |

---

> ⚠️ **For authorized security assessments only.**
> Only run HardenAudit on hosts you own or have explicit written permission to audit.
> The reports describe security weaknesses: handle them as confidential.

<p align="center"><sub>Built for those who check twice. 監査</sub></p>
