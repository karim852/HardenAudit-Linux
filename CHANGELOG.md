# Changelog

## Unreleased

- Animated console: banner, scanning beam with elapsed time on the step in progress (Lynis shows
  the section it is testing), one line per collector with what it found, counts per category
  with the High / Critical findings, gauges and severity strip at the end. POSIX sh (dash, bash,
  BusyBox ash). Plain lines as before when the output is not a terminal, in CI, with `TERM=dumb`,
  `NO_COLOR`, `HA_PLAIN=1` or `--plain`. Ctrl+C restores the terminal.
- The report opens in the browser at the end also under `sudo` (sudo removes `DISPLAY`): the
  desktop session of the sudo user is found (X11 / Wayland) and the browser runs as that user,
  never as root. `gio` and `sensible-browser` as fallbacks, WSL opens the Windows browser.
- `--lynis-timeout` default raised from 12000 s to 120000 s.
- `sudo ... -o <existing folder>` no longer changes the owner of that folder (only the report
  files, and the folder when the run created it).
- Options that need a value (`-o`, `-s`, `--lynis-timeout`, `--event-days`) give a clear message
  instead of "shift: can't shift that many".
- Pseudonymization also replaces people's accounts created with a system UID (UID below UID_MIN,
  home under /home).
- Report (shared template): detail window off screen on phones, results with "; " inside
  parentheses cut into rows, "Processes not from a package" label.

## 1.0.0

First public release of HardenAudit for Linux.

- POSIX `sh` + `awk` only (dash, BusyBox ash, bash; gawk, mawk, BusyBox awk): nothing to install.
- Lynis 3.1.8 baseline (CISOfy, GPLv3, bundled unmodified), stopped after `--lynis-timeout`
  (12000 s by default) with a clear message when the limit is reached.
- About 140 CIS-style checks in the 7 CIS sections, with the detected configuration.
- 75 extended read-only checks (`HA-xxxx`) in audit format: accounts and sudo, password policy
  and `chage -l`, AD / LDAP / FreeIPA clients, processes (secrets masked), applications and
  containers, web servers, databases and caches, TLS certificates, open ports and firewall,
  software and updates, end of life (OS, runtimes, kernel age), shares and permissions,
  logging, detection and SIEM forwarding.
- Same self-contained HTML report as HardenAudit for Windows, with an orange accent (generated from its template by
  `build/make_template.py`), findings CSV and full JSON; optional pseudonymization with the
  mapping kept on site.
- Subtle report motion (count-up, sliding highlight, spring detail window, decoded IDs), off
  with the reader's reduce-motion setting, in print, or with `<html data-motion="off">`.
- `build/check_output.py` and `build/ui_audit.py` checks; GitHub Actions CI on six
  distributions plus a full run on an Ubuntu VM, and release workflow.
