# Changelog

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
