# Changelog

## 1.1.2

Fixed
- The audit could run forever on a step that ends at once, often "Shares".
- PKGS-7388: false "no security repository" warning with `.sources` files and `mirror+file` lists.
- End-of-life dates checked one by one: Oracle Linux, SLES 11 to 15, Fedora up to 37, openSUSE 15.4, EuroLinux, Ubuntu 22.04, PHP 5, Python 3.5 and 3.10, Node.js, PostgreSQL 9, MariaDB, MySQL 5.6, Apache 2.0.
- sudo: `ALL, !command` rules, included files, file names with spaces and user IDs were missed.
- Last account of `/etc/passwd` missed when the file has no final newline.
- NFS: exports without a client, on several lines or open to `::/0` were missed. Samba: defaults of `[global]`.
- A program could hide by using the name of this script.
- Disks mounted on a folder with a space, PATH folders with spaces, systemd drop-in files.
- `-p`: second UID 0 account and LDAP domain names are replaced too.
- Full disk: clear error instead of a broken report. Working folder removed when the output is cut.
- Report: readable severity badges in the light theme, no spreadsheet formula in the CSV files.

Added
- End-of-life dates: older Ubuntu, Alpine, openSUSE and Fedora releases, Linux Mint 27, LMDE, Raspbian, Amazon Linux 1, Scientific Linux, Node.js 27, MariaDB 13, MySQL 26.
- 54 new unit tests.

Thanks to Needa for the first two reports.

## 1.1.1

Fixes of wrong results. Run the audit again on hosts audited with 1.1.0: some findings change.

- **ufw / firewalld**: allow rules were not recognised, so open ports were shown as "Blocked" and exposed
  services lost severity. Rules are now evaluated in order (first match wins), with LIMIT, port lists,
  ranges, application profiles, IPv6 rules, rules for one local address and firewalld rich rules.
- **nftables**: an input chain without rules and with policy accept (usual on Docker hosts) is no longer
  an active firewall.
- **Secrets in command lines**: also masked for `sshpass`, `curl -u`, `Authorization` / `X-Api-Key` / cookie
  headers, `redis-cli -a`, `ldapsearch -w`, `smbclient -U`, `mongosh`, `docker login`, `plink`, `snmpwalk`,
  `sqlplus`, `openssl -passin`, URLs, connection strings, JSON and `sh -c "..."` strings, and for values with
  spaces. Delete 1.1.0 reports of hosts where such commands were running, or treat them as secrets.
- **HA-2201**: `ssh -i <key>` and `rsync -e ssh` are no longer reported as reverse shells.
- **OpenSSH 9.8 and later** (`sshd-session`): failed and successful logons are counted again (HA-5011, HA-5010).
- **sudo**: members of any group (or User_Alias, user list, `%#gid`) allowed to run every command are
  administrators, not only sudo / wheel / admin. Rules written with tabs were cut: their NOPASSWD was missed.
- **HA-5005 / CIS 6.03**: a forwarder that is stopped or has no destination no longer counts as log collection.
- **`-p`**: names are replaced in the collected values only. An account called `apps`, `time` or `web` no longer
  damages the report.
- **HA-4005**: SGID-only programs are reviewed too. On a host with more than 20,000 world-writable files, SUID
  programs could be missing from the list without a warning. The image layers of containerd and k3s are no
  longer mixed with the programs of the host (Docker and Podman were already left out). `sudo.ws` and
  `sudo-rs` (Ubuntu 25.10 and later) are known programs.
- **HA-3003**: no permanent "reboot pending" on Alpine and Arch.
- **HA-3001**: on dnf systems whose repositories publish no security advisories, the report no longer says
  "no security update".
- Event window: the newest events are kept when there are more than 300,000.
- auditd is no longer listed as running because of a kernel thread.
- End of life: Ubuntu 26.04 / 26.10, CentOS Stream 10, SLES 15.7 / 16.x, Alpine 3.24 / 3.25, Fedora 45, PHP 8.5 /
  8.6, Python 3.14 / 3.15, Node.js 25 / 26, PostgreSQL 18 / 19, MySQL 8.1 to 9.7, MariaDB 10.7 to 12.3, Tomcat 9;
  exact dates for Fedora 42 to 44. Rolling releases (Kali, Arch, Tumbleweed...) are named as such.
- Tests: `tests/run_tests.sh` (unit tests, any shell and awk) and `tests/seeded_run.sh` (end to end on a
  disposable machine), both in CI, now also on Debian 13 and Arch.

## 1.1.0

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
