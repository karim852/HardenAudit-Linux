  // =====================================================================================
  // LINUX VIEWS - every node is built with el()/textContent; report data is never parsed as HTML.
  // =====================================================================================
  function relatedMulti(cats) {
    var f = findings.filter(function (x) { return cats.indexOf(x.Category) >= 0 && x.Severity !== "Passed" && x.Severity !== "Info"; });
    var d = el("div");
    if (!f.length) { d.appendChild(el("div", { "class": "note", text: "No open finding in this area." })); return d; }
    d.appendChild(dataTable([
      { key: "Severity", title: "Severity", nowrap: true, render: function (r) { return badge(r.Severity); }, sortVal: function (r) { return sevRank(r.Severity); } },
      { key: "ID", title: "ID", nowrap: true }, { key: "Name", title: "Finding" }, { key: "Result", title: "Result" }
    ], f.sort(function (a, b) { return sevRank(a.Severity) - sevRank(b.Severity); })));
    return d;
  }
  function pill(text, sev) { var b = el("span", { "class": "badge sev-" + sev, text: text }); b.style.minWidth = "0"; return b; }
  function ynPill(v, goodWhen) { if (v === null || v === undefined || v === "") return "—"; return pill(v ? "Yes" : "No", v === goodWhen ? "Passed" : "Medium"); }
  function chipToggle(label, on, onChange) {
    var b = el("button", { "class": "chip" + (on ? " on" : ""), type: "button", text: label });
    b.addEventListener("click", function () { on = !on; b.classList.toggle("on", on); onChange(on); });
    return b;
  }
  function selectFilter(rows, key, allLabel, onChange) {
    var s = el("select"); s.appendChild(el("option", { value: "", text: allLabel }));
    rows.map(function (r) { return str(r[key]); }).filter(function (x, i, a) { return x && a.indexOf(x) === i; }).sort().forEach(function (x) { s.appendChild(el("option", { value: x, text: x })); });
    s.addEventListener("change", onChange); return s;
  }
  function card(pairs) {
    var c = el("div", { "class": "card", style: "margin-bottom:10px" });
    pairs.forEach(function (p) { c.appendChild(el("div", { "class": "meta-item", style: "margin-bottom:6px" }, [el("div", { "class": "k", text: p[0] }), el("div", { "class": "v", text: str(p[1]) })])); });
    return c;
  }
  var HN = M.hostname || "host";
  var SY = I.system || {}, TM = I.time || {}, UP = I.updates || {}, FW = I.firewall || {}, SH = I.shares || {}, PM = I.perms || {}, L = I.logging || {};
  var PR = I.processes || {}, DIR = I.directory || {}, PW = I.passwordPolicy || {}, AP = I.apps || {};
  var PWST = { "OK": "Passed", "Weak": "Medium", "Not set": "Low", "Check": "Info", "Info": "Info" };
  var EOLST = { "End of life": "High", "End of life within 6 months": "Medium", "Supported": "Passed", "Not in the table": "Info" };
  function emptyNote(t) { return el("div", { "class": "note", text: t }); }

  // ---------- CIS-STYLE BENCHMARK ----------
  (function () {
    var v = document.getElementById("view-cis");
    var C = I.cis;
    if (!C) { v.appendChild(el("div", { "class": "note", text: "CIS view not available for this run." })); return; }
    v.appendChild(el("h2", { text: "CIS Benchmark (Linux, CIS-style checks)" }));
    v.appendChild(card([
      ["Checks", "Built-in checks following sections 1 to 7 of the CIS Benchmarks for Linux distributions (Ubuntu, Debian, RHEL family, SUSE...)"],
      ["Host role", C.role], ["Overall compliance (applicable checks)", C.compliance === null || C.compliance === undefined ? "n/a" : C.compliance + " %"]
    ]));
    v.appendChild(el("div", { "class": "note", text: "Check IDs (section.number) are this tool's own and are not the recommendation numbers of a specific CIS Benchmark version. Compliance counts only applicable checks: checks that do not apply to this host (container, service not installed, role) are shown as “Not applicable”. Level 1 and Level 2 are not distinguished. Using CIS Benchmarks in commercial deliverables requires a CIS SecureSuite membership." }));
    var ov = asArray(C.sections).map(function (s) { return { Id: s.Id, Title: s.Title, Passed: s.Passed, Failed: s.Failed, NotApplicable: s.NotApplicable, Compliance: s.Compliance }; });
    v.appendChild(el("h3", { text: "Compliance by section" }));
    v.appendChild(dataTable([
      { key: "Id", title: "Section", nowrap: true }, { key: "Title", title: "Title" },
      { key: "Passed", title: "Passed", sortVal: function (r) { return r.Passed; } }, { key: "Failed", title: "Failed", sortVal: function (r) { return r.Failed; } },
      { key: "NotApplicable", title: "Not applicable", sortVal: function (r) { return r.NotApplicable; } },
      { key: "Compliance", title: "Compliance", sortVal: function (r) { return r.Compliance === null ? -1 : r.Compliance; }, render: function (r) {
          if (r.Compliance === null || r.Compliance === undefined) return "—";
          var wrap = el("div", { style: "display:flex;align-items:center;gap:8px;min-width:160px" });
          var bar = el("div", { "class": "stack", style: "flex:1;margin:0" }); var sp = el("span", { "class": r.Compliance >= 80 ? "sev-Passed" : r.Compliance >= 50 ? "sev-Medium" : "sev-High" }); sp.style.width = r.Compliance + "%"; bar.appendChild(sp);
          wrap.appendChild(bar); wrap.appendChild(el("span", { text: r.Compliance + " %" })); return wrap; } }
    ], ov, { noDetail: true }));
    var D2 = C.detected || {};
    function bySec(arr, id) { return asArray(arr).filter(function (r) { return r.Section === id; }); }
    var detCols = [{ key: "Key", title: "Item", mono: true }, { key: "Value", title: "Current value", mono: true }, { key: "Expected", title: "Expected" }, { key: "Cis", title: "Check", nowrap: true }];
    var DET = [
      { src: "modules", title: "Kernel modules" }, { src: "mounts", title: "Mount points" }, { src: "sysctl", title: "Kernel parameters (sysctl)" },
      { src: "ssh", title: "SSH server settings" }, { src: "policy", title: "Password and lockout policy" }, { src: "auditrules", title: "Audit rules (auditd)" },
      { src: "perms", title: "File permissions" }
    ];
    var CST = { "Passed": "Passed", "Failed": "High", "Not applicable": "Info" };
    asArray(C.sections).forEach(function (s) {
      var sevc = s.Compliance === null ? "Info" : s.Compliance >= 80 ? "Passed" : s.Compliance >= 50 ? "Medium" : "High";
      var box = el("details", { "class": "finding bl-" + sevc });
      if (s.Id === "1") box.open = true;
      box.appendChild(el("summary", null, [
        el("span", { "class": "cat", text: "Section " + s.Id }), pill(s.Compliance === null ? "n/a" : s.Compliance + " %", sevc),
        el("span", { text: s.Title }), el("span", { "class": "cat", text: s.Passed + " passed • " + s.Failed + " failed • " + s.NotApplicable + " n/a" })
      ]));
      var body = el("div", { style: "padding:4px 14px 14px" });
      body.appendChild(el("h3", { text: "Checks" }));
      var failedOnly = false, tbl;
      var fb = chipToggle("Failed only", false, function (on) { failedOnly = on; tbl.refresh(); });
      tbl = dataTable([
        { key: "Status", title: "Status", nowrap: true, render: function (r) { return pill(r.Status, CST[r.Status] || "Info"); } },
        { key: "ID", title: "ID", nowrap: true, sortVal: function (r) { return String(r.ID).split(".").map(function (x) { return ("0000" + x).slice(-4); }).join("."); } },
        { key: "Name", title: "Recommendation" }, { key: "Result", title: "Current value", mono: true }, { key: "Recommended", title: "Expected", mono: true },
        { key: "Severity", title: "Severity" }, { key: "Note", title: "Note" }
      ], asArray(s.Checks), { csvName: "cis_" + s.Id + "_checks_" + HN + ".csv", extraToolbar: [fb], rowFilter: function (r) { return !failedOnly || r.Status === "Failed"; } });
      body.appendChild(tbl);
      if (s.Id === "4" && asArray(FW.products).length) {
        body.appendChild(el("h3", { text: "Firewall products found" }));
        body.appendChild(dataTable([{ key: "Product", title: "Product" }, { key: "State", title: "State" }, { key: "DefaultInbound", title: "Inbound default" }], asArray(FW.products), { noDetail: true }));
      }
      DET.forEach(function (d) {
        var rows = bySec(D2[d.src], s.Id);
        if (!rows.length) return;
        body.appendChild(el("h3", { text: "Detected configuration — " + d.title }));
        body.appendChild(dataTable(detCols, rows, { csvName: "cis_" + s.Id + "_" + d.src + "_" + HN + ".csv" }));
      });
      box.appendChild(body);
      v.appendChild(box);
    });
  })();

  // ---------- SYSTEM ----------
  invSection("view-system", [
    { title: "Open findings", content: relatedMulti(["Time synchronization", "System hardening"]) },
    { title: "Overview", content: kvTable(SY.overview) },
    { title: "Operating system", content: kvTable(SY.os) },
    { title: "Hardening (mandatory access control, Secure Boot, kernel parameters)", content: kvTable(SY.hardening) },
    { title: "Time synchronisation", content: kvTable([
        { Item: "Service", Value: TM.service || "none running" }, { Item: "Synchronised", Value: TM.synchronized || "unknown" },
        { Item: "Configured sources", Value: TM.servers || "not found" }].concat(asArray(TM.details))) }
  ]);

  // ---------- ACCOUNTS ----------
  (function () {
    var acc = asArray(I.accounts);
    var interOnly = true, accTbl;
    var ib = chipToggle("Interactive accounts only", true, function (on) { interOnly = on; accTbl.refresh(); });
    accTbl = dataTable([
      { key: "Name", title: "Account" }, { key: "UID", title: "UID", sortVal: function (r) { return Number(r.UID); } },
      { key: "Interactive", title: "Login shell", render: function (r) { return yesNo(r.Interactive); } },
      { key: "PasswordStatus", title: "Password" }, { key: "IsAdmin", title: "Admin", render: function (r) { return r.IsAdmin ? pill("Yes", "Medium") : "No"; } },
      { key: "LastLogin", title: "Last logon", nowrap: true, render: function (r) { return r.LastLogin || (r.Interactive ? "never / unknown" : ""); } },
      { key: "DaysSinceLogin", title: "Days inactive", sortVal: function (r) { return r.DaysSinceLogin == null ? 1e9 : r.DaysSinceLogin; } },
      { key: "PasswordAgeDays", title: "Password age (days)", sortVal: function (r) { return r.PasswordAgeDays == null ? -1 : r.PasswordAgeDays; } },
      { key: "MaxDays", title: "Max age", render: function (r) { return r.MaxDays == null ? "" : r.MaxDays >= 99999 ? "never expires" : String(r.MaxDays); } },
      { key: "AuthorizedKeys", title: "SSH keys", sortVal: function (r) { return Number(r.AuthorizedKeys) || 0; } },
      { key: "Groups", title: "Groups", render: function (r) { return asArray(r.Groups).join(", "); } },
      { key: "Shell", title: "Shell", mono: true }, { key: "Home", title: "Home", mono: true }
    ], acc, { csvName: "accounts_" + HN + ".csv", extraToolbar: [ib], rowFilter: function (r) { return !interOnly || r.Interactive || r.UID === 0; } });
    invSection("view-accounts", [
      { title: "Open findings", content: relatedMulti(["Accounts", "Remote access (SSH)", "Directory services"]) },
      { title: "Accounts with administrative rights (UID 0, sudo / wheel group, sudoers rules)", content: dataTable([
        { key: "Name", title: "Account" }, { key: "UID", title: "UID" }, { key: "Via", title: "Granted by" }, { key: "Interactive", title: "Login shell", render: function (r) { return yesNo(r.Interactive); } }
      ], asArray(I.admins)) },
      { title: "Local accounts (/etc/passwd + /etc/shadow)", content: accTbl,
        note: "Last logon source: " + (I.lastLogonSource || "none available") + ". Accounts managed in a directory (AD / LDAP via SSSD or winbind) do not appear here unless they have a local entry; audit them in the directory." },
      { title: "Password and lockout policy", content: (function () {
          var d = el("div");
          d.appendChild(card([["Password quality module", PW.module || "none"], ["Lockout module", PW.lockout || "none"],
            ["Weak settings", String(PW.weak == null ? "?" : PW.weak)], ["Per-account values read with", PW.chage ? "chage -l (run as root)" : "/etc/shadow (chage needs root)"]]));
          var weakOnly = false, t;
          var wb = chipToggle("Weak only", false, function (on) { weakOnly = on; t.refresh(); });
          t = dataTable([
            { key: "Status", title: "Status", nowrap: true, render: function (r) { return pill(r.Status, PWST[r.Status] || "Info"); } },
            { key: "Source", title: "Source" }, { key: "Setting", title: "Setting", mono: true }, { key: "Value", title: "Current value", mono: true }, { key: "Recommended", title: "Recommended" }
          ], asArray(PW.settings), { csvName: "password_policy_" + HN + ".csv", extraToolbar: [wb], rowFilter: function (r) { return !weakOnly || r.Status === "Weak"; } });
          d.appendChild(t); return d;
        })(), note: "Read from /etc/login.defs, /etc/default/useradd, pwquality.conf, faillock.conf, pwhistory.conf and the PAM stack. login.defs values apply to accounts created afterwards; the values in force for each existing account are in the next table." },
      { title: "Password ageing per account (chage -l)", content: dataTable([
        { key: "Account", title: "Account" }, { key: "Status", title: "Status", nowrap: true, render: function (r) { return pill(r.Status, r.Status === "OK" ? "Passed" : r.Status === "Locked" ? "Info" : r.Status === "Empty password" ? "High" : "Medium"); } },
        { key: "Hash", title: "Hash", render: function (r) { return /MD5|DES|SHA-1|SHA-256|empty/.test(r.Hash) ? pill(r.Hash, /SHA-256/.test(r.Hash) ? "Low" : "High") : str(r.Hash); } },
        { key: "LastChange", title: "Last change", nowrap: true }, { key: "MinDays", title: "Min days" }, { key: "MaxDays", title: "Max days", render: function (r) { return r.MaxDays === "99999" ? "99999 (never)" : str(r.MaxDays); } },
        { key: "WarnDays", title: "Warn days" }, { key: "PasswordExpires", title: "Password expires", nowrap: true }, { key: "PasswordInactive", title: "Inactive after", nowrap: true },
        { key: "AccountExpires", title: "Account expires", nowrap: true }, { key: "Source", title: "Read with" }
      ], asArray(PW.accounts), { csvName: "password_ageing_" + HN + ".csv" }), note: "Interactive accounts and accounts with a password. The hash algorithm comes from the prefix of the hash in /etc/shadow (the hash itself is never copied)." },
      { title: "PAM password and lockout lines", content: dataTable([{ key: "Line", title: "PAM line (pam_unix, pam_pwquality, pam_faillock, pam_pwhistory)", mono: true }], asArray(PW.pam), { noDetail: true }) },
      { title: "sudo rules (/etc/sudoers and /etc/sudoers.d)", content: dataTable([
        { key: "Principal", title: "User / %group" }, { key: "Rule", title: "Rule", mono: true },
        { key: "NoPassword", title: "NOPASSWD", render: function (r) { return r.NoPassword ? pill("Yes", "Medium") : "No"; } },
        { key: "AllCommands", title: "All commands", render: function (r) { return yesNo(r.AllCommands); } }, { key: "File", title: "File", mono: true }
      ], asArray(I.sudoers), { csvName: "sudoers_" + HN + ".csv" }) },
      { title: "Directory services (AD / LDAP / FreeIPA)", content: (function () {
          var d = el("div");
          if (!DIR.joined && !DIR.type) { d.appendChild(emptyNote("No directory integration detected (no realmd, SSSD, winbind, nslcd or FreeIPA configuration): the host uses local accounts only.")); return d; }
          d.appendChild(card([["Directory", (DIR.type || "?") + (DIR.domain ? " \u2014 " + DIR.domain : "")], ["Client", DIR.client || "?"], ["Joined", DIR.joined ? "Yes" : "No"],
            ["Directory servers", DIR.servers || "discovered through DNS (not set)"], ["Who can log on", DIR.access || "not determined"]]));
          var iss = asArray(DIR.issues);
          if (iss.length) { d.appendChild(el("h3", { text: "Issues" })); d.appendChild(dataTable([{ key: "Issue", title: "Issue" }], iss, { noDetail: true })); }
          d.appendChild(el("h3", { text: "Configuration summary" })); d.appendChild(kvTable(DIR.summary));
          if (asArray(DIR.realm).length) { d.appendChild(el("h3", { text: "realm list" })); d.appendChild(dataTable([{ key: "Realm", title: "Realm" }, { key: "Key", title: "Setting", mono: true }, { key: "Value", title: "Value", mono: true }], asArray(DIR.realm), { noDetail: true })); }
          if (asArray(DIR.sssd).length) { d.appendChild(el("h3", { text: "SSSD settings (sssd.conf)" })); d.appendChild(dataTable([{ key: "Section", title: "Section", mono: true }, { key: "Key", title: "Setting", mono: true }, { key: "Value", title: "Value", mono: true }], asArray(DIR.sssd), { csvName: "sssd_" + HN + ".csv", noDetail: true })); }
          d.appendChild(el("h3", { text: "Directory groups and users in the local sudoers" }));
          d.appendChild(dataTable([{ key: "Principal", title: "Group / user" }, { key: "Rule", title: "Rule", mono: true }, { key: "NoPassword", title: "NOPASSWD", render: function (r) { return r.NoPassword ? pill("Yes", "Medium") : "No"; } }, { key: "File", title: "File", mono: true }], asArray(DIR.sudo)));
          d.appendChild(el("h3", { text: "Directory accounts seen on this host" }));
          d.appendChild(dataTable([{ key: "User", title: "Account" }, { key: "Seen", title: "Seen as" }, { key: "Home", title: "Home folder", mono: true }, { key: "Date", title: "Date", nowrap: true }], asArray(DIR.users), { csvName: "directory_users_" + HN + ".csv" }));
          if (asArray(DIR.keytab).length) { d.appendChild(el("h3", { text: "Kerberos keytab principals" })); d.appendChild(dataTable([{ key: "Principal", title: "Principal", mono: true }, { key: "Kvno", title: "KVNO" }, { key: "Timestamp", title: "Timestamp" }], asArray(DIR.keytab), { noDetail: true })); }
          return d;
        })(), note: "Directory accounts are not listed in /etc/passwd: the host only knows those that have a home folder here or have logged on (wtmp). Audit group membership and password policy of directory accounts in the directory itself." },
      { title: "SSH authorized keys", content: dataTable([
        { key: "User", title: "Account" }, { key: "File", title: "File", mono: true }, { key: "Keys", title: "Keys" }, { key: "Mode", title: "Mode", mono: true },
        { key: "Owner", title: "Owner" }, { key: "Issue", title: "Issue", render: function (r) { return r.Issue ? pill(r.Issue, "High") : "OK"; } }
      ], asArray(I.sshKeys)) },
      { title: "SSH server configuration", content: (I.ssh && I.ssh.present) ? dataTable([{ key: "Key", title: "Setting", mono: true }, { key: "Value", title: "Value", mono: true }], asArray(I.ssh.settings), { csvName: "sshd_" + HN + ".csv", noDetail: true }) : el("div", { "class": "note", text: "OpenSSH server not installed." }),
        note: I.ssh && I.ssh.present ? "Source: " + (I.ssh.source || "") : "" }
    ]);
  })();

  // ---------- OPEN PORTS ----------
  (function () {
    var ports = asArray(I.ports);
    var hideLo = true, tbl;
    var lb = chipToggle("Hide loopback", true, function (on) { hideLo = on; tbl.refresh(); });
    tbl = dataTable([
      { key: "Protocol", title: "Proto", nowrap: true }, { key: "LocalAddress", title: "Address", mono: true },
      { key: "LocalPort", title: "Port", sortVal: function (r) { return Number(r.LocalPort); } },
      { key: "Exposure", title: "Exposure", render: function (r) { return pill(r.Exposure, r.Exposure === "Loopback only" ? "Passed" : r.Exposure === "All interfaces" ? "Medium" : "Low"); } },
      { key: "ProcessName", title: "Process" }, { key: "PID", title: "PID" }, { key: "User", title: "User" }, { key: "Service", title: "systemd unit" },
      { key: "Firewall", title: "Firewall", render: function (r) { return r.Reachable === true ? pill(r.Firewall, "High") : r.Reachable === false ? pill(r.Firewall, "Passed") : r.Firewall; } },
      { key: "ProcessPath", title: "Executable", mono: true }
    ], ports, { csvName: "ports_" + HN + ".csv", extraToolbar: [lb], rowFilter: function (r) { return !hideLo || r.Exposure !== "Loopback only"; } });
    invSection("view-ports", [
      { title: "Open findings", content: relatedMulti(["Network listeners", "Host firewall"]) },
      { title: "Host firewall", content: card([
        ["Firewall in use", FW.product || "none"], ["Active", FW.active ? "Yes" : "No"], ["Inbound default policy", FW.defaultInbound || "unknown"],
        ["Rules evaluated per port", FW.evaluated ? "Yes (ufw / firewalld allow rules)" : "No (nftables / iptables rule sets are listed below but not evaluated per port)"]]) },
      { title: "Listening TCP / UDP ports", content: tbl,
        note: "Read from the kernel socket tables (/proc/net), so all 65,535 TCP and UDP ports are covered. “Firewall” tells whether the active host firewall allows the port; network firewalls between this host and its clients are not taken into account: confirm exposure with a scan inside the authorised scope." },
      { title: "Firewall rules", content: dataTable([{ key: "Product", title: "Product" }, { key: "Rule", title: "Rule", mono: true }], asArray(FW.rules), { csvName: "firewall_rules_" + HN + ".csv", noDetail: true }) }
    ]);
  })();

  // ---------- PROCESSES ----------
  (function () {
    var list = asArray(PR.list), flaggedOnly = false, hideCtr = false, tbl;
    var fb = chipToggle("Flagged only", false, function (on) { flaggedOnly = on; tbl.refresh(); });
    var cb = chipToggle("Hide container processes", false, function (on) { hideCtr = on; tbl.refresh(); });
    var us = selectFilter(list, "User", "All users", function () { tbl.refresh(); });
    tbl = dataTable([
      { key: "PID", title: "PID", sortVal: function (r) { return Number(r.PID); } }, { key: "User", title: "User" }, { key: "Name", title: "Name" },
      { key: "Flags", title: "Flags", render: function (r) { if (!r.Flags) return ""; if (r.Flags === "this audit") return pill("this audit", "Info"); return pill(r.Flags.replace(/;$/, "").replace(/;/g, ", "), /reverse-shell|miner/.test(r.Flags) ? "Critical" : "High"); }, sortVal: function (r) { return r.Flags && r.Flags !== "this audit" ? 0 : 1; } },
      { key: "Executable", title: "Executable", mono: true, nowrap: true },
      { key: "Package", title: "Package", render: function (r) { return r.Package ? r.Package : (r.Executable && !r.Container ? pill("not packaged", "Low") : ""); } },
      { key: "Started", title: "Started", nowrap: true }, { key: "MemoryKB", title: "Memory (MB)", render: function (r) { return r.MemoryKB == null ? "" : (r.MemoryKB / 1024).toFixed(1); }, sortVal: function (r) { return Number(r.MemoryKB) || 0; } },
      { key: "Unit", title: "systemd unit" }, { key: "Container", title: "Container", render: function (r) { return r.Container ? "yes" : ""; } },
      { key: "CommandLine", title: "Command line", mono: true, nowrap: true, render: function (r) { var c = str(r.CommandLine); return c.length > 120 ? c.slice(0, 120) + "\u2026" : c; } }
    ], list, { csvName: "processes_" + HN + ".csv", extraToolbar: [us, fb, cb], rowFilter: function (r) {
      return (!flaggedOnly || (r.Flags && r.Flags !== "this audit")) && (!hideCtr || !r.Container) && (!us.value || r.User === us.value); } });
    invSection("view-processes", [
      { title: "Open findings", content: relatedMulti(["Processes"]) },
      { title: "Summary", content: (function () {
          var d = el("div");
          d.appendChild(card([["Processes", String(PR.total || 0) + " (+ " + (PR.kernelThreads || 0) + " kernel threads, not listed)"], ["Flagged", String(list.filter(function (r) { return r.Flags && r.Flags !== "this audit"; }).length)],
            ["Processes not from a package", String(list.filter(function (r) { return r.Executable && !r.Package && !r.Container; }).length)]]));
          d.appendChild(dataTable([{ key: "User", title: "User" }, { key: "Count", title: "Processes", sortVal: function (r) { return Number(r.Count); } }, { key: "MemoryMB", title: "Memory (MB)", sortVal: function (r) { return Number(r.MemoryMB); } }], asArray(PR.byUser), { noDetail: true }));
          return d; })() },
      { title: "Running processes", content: tbl, note: "Snapshot taken at the start of the audit. Command lines are cut to 120 characters in the table: click a row for the full line (also in the CSV export). Secrets in command lines (password=, --token, mysql -p, user:password@ in URLs) are replaced by ***. Flags: deleted executable, user-writable or temporary folder, in-memory (memfd), reverse-shell or crypto-miner patterns, process named like a kernel thread." }
    ]);
  })();

  // ---------- APPLICATIONS ----------
  (function () {
    var comps = asArray(AP.components), ctrs = asArray(AP.containers), web = asArray(AP.web), dbs = asArray(AP.databases), certs = asArray(AP.certificates);
    var CST2 = { "Valid": "Passed", "Expired": "High", "Expires within 30 days": "Medium", "not readable": "Info" };
    invSection("view-apps", [
      { title: "Open findings", content: relatedMulti(["Applications & containers"]) },
      { title: "Platforms and runtimes", content: dataTable([{ key: "Category", title: "Category" }, { key: "Name", title: "Component" }, { key: "Version", title: "Version", mono: true, nowrap: true }, { key: "State", title: "State / setting" }, { key: "Detail", title: "Detail", mono: true }], comps, { csvName: "app_components_" + HN + ".csv" }) },
      { title: "Containers (" + ctrs.length + ")", content: ctrs.length ? dataTable([
          { key: "Engine", title: "Engine" }, { key: "Name", title: "Name" }, { key: "Image", title: "Image", mono: true }, { key: "Status", title: "Status" }, { key: "User", title: "User", render: function (r) { return r.User === "root" ? pill("root", "Low") : str(r.User); } },
          { key: "Ports", title: "Published ports", mono: true }, { key: "Network", title: "Network" }, { key: "Risk", title: "Risk", render: function (r) { return r.Risk ? pill(r.Risk.replace(/; $/, ""), /privileged|socket|root file system/.test(r.Risk) ? "High" : "Medium") : ""; } },
          { key: "Mounts", title: "Mounts", mono: true }, { key: "Created", title: "Created", nowrap: true }], ctrs, { csvName: "containers_" + HN + ".csv" })
        : emptyNote("No container found (or the container API was not accessible to this account).") },
      { title: "Web servers", content: web.length ? dataTable([{ key: "Server", title: "Server" }, { key: "Version", title: "Version", mono: true, nowrap: true }, { key: "State", title: "State" }, { key: "Ports", title: "Ports", nowrap: true },
          { key: "Disclosure", title: "Version disclosure" }, { key: "TlsProtocols", title: "TLS protocols", mono: true }, { key: "DirectoryListing", title: "Directory listing", render: function (r) { return r.DirectoryListing && r.DirectoryListing !== "off" ? pill(r.DirectoryListing, "Low") : str(r.DirectoryListing); } },
          { key: "Sites", title: "Sites (server names)", mono: true }], web) : emptyNote("No web server (nginx, Apache, lighttpd, Caddy, HAProxy, Tomcat) found.") },
      { title: "Databases and caches", content: dbs.length ? dataTable([{ key: "Name", title: "Server" }, { key: "Version", title: "Version", mono: true, nowrap: true }, { key: "State", title: "State" }, { key: "Ports", title: "Ports", nowrap: true },
          { key: "Exposure", title: "Listening on", mono: true }, { key: "Authentication", title: "Authentication", mono: true }], dbs) : emptyNote("No database or cache server (PostgreSQL, MySQL, MariaDB, Redis, MongoDB, Elasticsearch, memcached) found.") },
      { title: "TLS certificates used by the services", content: certs.length ? dataTable([
          { key: "Status", title: "Status", nowrap: true, render: function (r) { var k = String(r.Status).split(",")[0]; return pill(r.Status, CST2[k] || "Info"); } },
          { key: "Service", title: "Service" }, { key: "Subject", title: "Subject" }, { key: "Issuer", title: "Issuer" }, { key: "NotAfter", title: "Expires", nowrap: true },
          { key: "Key", title: "Key", nowrap: true }, { key: "Signature", title: "Signature" }, { key: "File", title: "File", mono: true }], certs, { csvName: "certificates_" + HN + ".csv" }) : emptyNote("No TLS certificate referenced by the detected services.") }
    ].concat(asArray(AP.kubelet).length ? [{ title: "Kubernetes kubelet", content: dataTable([{ key: "Config", title: "Configuration", mono: true }, { key: "AnonymousAuth", title: "Anonymous auth" }, { key: "ReadOnlyPort", title: "Read-only port" }, { key: "AuthorizationMode", title: "Authorization" }], asArray(AP.kubelet), { noDetail: true }) }] : []));
  })();

  // ---------- SOFTWARE ----------
  (function () {
    var sw = asArray(I.software), tbl;
    var src = selectFilter(sw, "Source", "All sources", function () { tbl.refresh(); });
    tbl = dataTable([{ key: "Name", title: "Package" }, { key: "Version", title: "Version", mono: true, nowrap: true }, { key: "Architecture", title: "Arch" },
      { key: "Source", title: "Source" }, { key: "InstallDate", title: "Installed", nowrap: true }], sw,
      { csvName: "software_" + HN + ".csv", extraToolbar: [src], rowFilter: function (r) { return !src.value || r.Source === src.value; } });
    var vul = asArray(D.hk && D.hk.vulnerablePackages);
    var oe = M.osEol || {};
    var eolBox = el("div");
    eolBox.appendChild(card([["Operating system", M.os || ""], ["Vendor support", oe.date ? oe.date + " (" + (oe.label || "") + ")" : "not in the built-in table"],
      ["Status", oe.status === "eol" ? "END OF LIFE" + (oe.extended ? " \u2014 " + oe.extended : "") : oe.status === "soon" ? "Ends in " + oe.daysLeft + " days" : oe.status === "supported" ? "Supported (" + oe.daysLeft + " days left)" : "Unknown"],
      ["Running kernel built", AP.kernelBuild ? AP.kernelBuild + " (" + AP.kernelAgeDays + " days ago)" : "unknown"]]));
    eolBox.appendChild(dataTable([
      { key: "Status", title: "Status", nowrap: true, render: function (r) { return pill(r.Status, EOLST[r.Status] || "Info"); }, sortVal: function (r) { return r.Status === "End of life" ? 0 : r.Status === "Supported" ? 2 : 1; } },
      { key: "Component", title: "Component" }, { key: "Version", title: "Version", mono: true, nowrap: true }, { key: "EndOfLife", title: "Upstream end of life", nowrap: true }, { key: "Source", title: "Installed from" }
    ], asArray(AP.eol), { csvName: "end_of_life_" + HN + ".csv" }));
    invSection("view-software", [
      { title: "Open findings", content: relatedMulti(["Installed software"]) },
      { title: "End of life (operating system, runtimes and servers)", content: eolBox, note: "Upstream end-of-life dates from a built-in table (December 2026). A distribution can keep patching its packaged version after the upstream date (e.g. Ubuntu, RHEL): confirm in its security tracker." },
      { title: "Installed packages (" + sw.length + ")", content: tbl, note: "Inventory from the package manager (dpkg, rpm, apk or pacman) plus snap and flatpak applications. Software installed by hand in /opt or /usr/local is listed in finding HA-3106 only." }
    ].concat(vul.length ? [{ title: "Packages reported as vulnerable by Lynis (" + vul.length + ")", content: dataTable([{ key: "Package", title: "Package" }], vul, { noDetail: true }),
      note: "Lynis asks the distribution security tooling (apt / dnf / zypper security metadata, debsecan, arch-audit...) which installed packages have a pending security fix." }] : []));
  })();

  // ---------- UPDATES ----------
  (function () {
    var pend = asArray(UP.pendingList), secOnly = false, tbl;
    var sb = chipToggle("Security only", false, function (on) { secOnly = on; tbl.refresh(); });
    tbl = dataTable([{ key: "Package", title: "Package" }, { key: "Current", title: "Installed", mono: true }, { key: "Available", title: "Available", mono: true },
      { key: "Security", title: "Security", render: function (r) { return r.Security === true ? pill("Security", "High") : r.Security === false ? "No" : "unknown"; } },
      { key: "Repository", title: "Repository" }], pend, { csvName: "pending_updates_" + HN + ".csv", extraToolbar: [sb], rowFilter: function (r) { return !secOnly || r.Security === true; } });
    invSection("view-updates", [
      { title: "Open findings", content: relatedMulti(["Updates & lifecycle"]) },
      { title: "Update status", content: kvTable([
        { Item: "Package manager", Value: UP.manager || "none" },
        { Item: "Pending updates", Value: UP.checked ? String(UP.pending) : "not determined" },
        { Item: "Of which security", Value: UP.securityKnown ? String(UP.security) : "not classified by this package manager" },
        { Item: "Package index last refreshed", Value: UP.indexAgeDays == null ? "unknown" : UP.indexAgeDays + " day(s) ago" },
        { Item: "Last package update", Value: UP.lastUpdate ? UP.lastUpdate + (UP.lastUpdateDays != null ? " (" + UP.lastUpdateDays + " days ago)" : "") : "unknown" },
        { Item: "Reboot required", Value: UP.rebootRequired ? "Yes — " + (UP.rebootReason || "") : "No" },
        { Item: "Running kernel", Value: UP.runningKernel || "" }, { Item: "Newest installed kernel", Value: UP.newestKernel || "n/a" },
        { Item: "Automatic updates", Value: UP.auto || "" }]) },
      { title: "Pending updates (" + pend.length + ")", content: tbl, note: "Computed from the local package index without refreshing it (the audit is read-only). Run the audit after the usual index refresh for complete results." },
      { title: "Package changes per day (history)", content: dataTable([{ key: "Date", title: "Date", nowrap: true }, { key: "Action", title: "Action" }, { key: "Packages", title: "Packages", sortVal: function (r) { return Number(r.Packages) || 0; } }], asArray(UP.history), { noDetail: true }) }
    ]);
  })();

  // ---------- SHARES & PERMISSIONS ----------
  invSection("view-shares", [
    { title: "Open findings", content: relatedMulti(["Shares & permissions"]) },
    { title: "Samba (SMB) shares", content: dataTable([
      { key: "Share", title: "Share" }, { key: "Path", title: "Path", mono: true },
      { key: "Writable", title: "Writable", render: function (r) { return yesNo(r.Writable); } },
      { key: "Guest", title: "Guest access", render: function (r) { return r.Guest ? pill("Yes", r.Writable ? "High" : "Medium") : "No"; } },
      { key: "ValidUsers", title: "Valid users" }, { key: "Browseable", title: "Browseable", render: function (r) { return yesNo(r.Browseable); } }
    ], asArray(SH.samba)), note: "From testparm / smb.conf." + (SH.mapToGuest ? " map to guest = " + SH.mapToGuest + "." : "") },
    { title: "NFS exports", content: dataTable([{ key: "Path", title: "Export", mono: true }, { key: "Clients", title: "Clients" }, { key: "Options", title: "Options", mono: true },
      { key: "Risk", title: "Risk", render: function (r) { return r.Risk ? pill(r.Risk, /no_root_squash/.test(r.Risk) ? "High" : "Medium") : "OK"; } }, { key: "File", title: "File", mono: true }], asArray(SH.nfs)) },
    { title: "Sensitive system files", content: dataTable([{ key: "Path", title: "File", mono: true }, { key: "Mode", title: "Mode", mono: true }, { key: "Owner", title: "Owner" }, { key: "Group", title: "Group" },
      { key: "Expected", title: "Max mode", mono: true }, { key: "Status", title: "Status", render: function (r) { return r.Status === "OK" ? pill("OK", "Passed") : pill(r.Status, r.Dangerous ? "High" : "Low"); } }], asArray(PM.sensitive)) },
    { title: "Executable locations writable by non-root users", content: dataTable([{ key: "Path", title: "Path", mono: true }, { key: "Context", title: "Context" }, { key: "Mode", title: "Mode", mono: true },
      { key: "Owner", title: "Owner" }, { key: "Group", title: "Group" }, { key: "Issue", title: "Issue", render: function (r) { return pill(r.Issue, "High"); } }], asArray(PM.writableExec), { csvName: "writable_exec_" + HN + ".csv" }),
      note: "PATH folders, systemd unit files and the binaries of enabled services, cron and init scripts, login scripts, ld.so preload configuration." },
    { title: "SUID / SGID programs", content: PM.scanned ? dataTable([{ key: "Path", title: "Program", mono: true }, { key: "Mode", title: "Mode", mono: true }, { key: "Owner", title: "Owner" }, { key: "Group", title: "Group" },
      { key: "Package", title: "Package" }, { key: "Known", title: "Expected", render: function (r) { return r.Known && !/not owned/.test(r.Package) ? pill("Standard", "Passed") : pill("Review", /not owned/.test(r.Package) ? "High" : "Medium"); } }], asArray(PM.suid), { csvName: "suid_sgid_" + HN + ".csv" })
      : el("div", { "class": "note", text: "File system scan skipped (--quick)." }) },
    { title: "World-writable files and directories", content: PM.scanned ? dataTable([{ key: "Path", title: "Path", mono: true }, { key: "Type", title: "Type" }, { key: "Mode", title: "Mode", mono: true }, { key: "Owner", title: "Owner" }, { key: "Group", title: "Group" }],
      asArray(PM.worldWritable), { csvName: "world_writable_" + HN + ".csv" }) : el("div", { "class": "note", text: "File system scan skipped (--quick)." }),
      note: "Local file systems (ext4, xfs, btrfs...) except /proc, /sys, /dev, /run and container storage; directories with the sticky bit (/tmp) are expected. Up to 2,000 entries." },
    { title: "Files without a valid owner or group", content: dataTable([{ key: "Path", title: "Path", mono: true }], asArray(PM.unowned), { noDetail: true }) },
    { title: "Home directories", content: dataTable([{ key: "User", title: "Account" }, { key: "Home", title: "Home", mono: true }, { key: "Mode", title: "Mode", mono: true }, { key: "Owner", title: "Owner" },
      { key: "Status", title: "Status", render: function (r) { return r.Status === "OK" ? pill("OK", "Passed") : pill(r.Status, "Medium"); } }, { key: "DotFiles", title: "Dot files" }], asArray(PM.homes)) }
  ]);

  // ---------- LOGGING & DETECTION ----------
  (function () {
    var COV = { "Collected": "Passed", "Enabled - none in window": "Low", "Not collected": "Info" };
    var keyOnly = false, covTbl;
    var kb = chipToggle("Key events only", false, function (on) { keyOnly = on; covTbl.refresh(); });
    covTbl = dataTable([
      { key: "Status", title: "Status", nowrap: true, render: function (r) { return pill(r.Status, COV[r.Status] || "Info"); } },
      { key: "Area", title: "Area" }, { key: "Event", title: "Event" }, { key: "UseCase", title: "Detection use case" },
      { key: "Count", title: "Count", sortVal: function (r) { return Number(r.Count) || 0; } }, { key: "LastSeen", title: "Last seen", nowrap: true },
      { key: "Forwarded", title: "Forwarded" }, { key: "KeyEvent", title: "Key event", render: function (r) { return yesNo(r.KeyEvent); } }
    ], asArray(L.coverage), { csvName: "event_coverage_" + HN + ".csv", extraToolbar: [kb], rowFilter: function (r) { return !keyOnly || r.KeyEvent; } });
    var jd = L.journald || {}, au = L.auditd || {};
    var fwdAgents = asArray(L.agents).filter(function (a) { return /SIEM|forwarder/i.test(a.Role) && a.Status === "Running"; });
    invSection("view-logging", [
      { title: "Open findings", content: relatedMulti(["Logging & detection"]) },
      { title: "Summary", content: card([
        ["Local logging", "journald storage " + (jd.storage || "?") + (jd.persistent === "yes" ? " (persistent)" : jd.persistent === "no" ? " (volatile)" : "") + (L.syslog ? ", " + L.syslog + " running" : ", no syslog daemon")],
        ["Kernel audit (auditd)", (au.installed ? (au.active ? "running" : "installed, not running") : "not installed") + (au.installed ? ", " + (au.rules || 0) + " rule(s)" + (au.immutable ? ", immutable" : "") + (au.source ? " — " + au.source : "") : "")],
        ["Collection / forwarding", asArray(L.forwarders).map(function (f) { return f.Agent + " → " + f.Destination; }).concat(fwdAgents.map(function (a) { return a.Product + " (running)"; })).join("; ") || "None detected"],
        ["EDR / anti-malware", asArray(L.agents).filter(function (a) { return /EDR|malware/i.test(a.Role); }).map(function (a) { return a.Product + " (" + a.Status + ")"; }).join(", ") || "None detected"],
        ["Events read for the coverage", (L.eventsRead || 0) + " line(s) — " + (L.coverageSource || "no log readable")],
        ["Canary event", D.canary ? ("auth.notice, tag HardenAudit, token " + D.canary.token + " at " + D.canary.time + ". Search this token in the SIEM.") : "Not emitted (use --emit-canary)"]]) },
      { title: "Detection coverage (events present in the logs)", content: covTbl,
        note: "Counts of each event type in the logs read (journal of the last " + (M.eventWindowDays || "?") + " days when available, otherwise the auth / secure / messages files). “Enabled - none in window” can simply mean the action did not happen; it is not proof of a gap." },
      { title: "Kernel audit rules by area (auditd)", content: dataTable([
        { key: "Covered", title: "Covered", nowrap: true, render: function (r) { return r.Covered ? pill("Yes", "Passed") : pill("No", "Medium"); } },
        { key: "Area", title: "Area" }, { key: "UseCase", title: "Detection use case" }, { key: "Rule", title: "Matching rule", mono: true }, { key: "Keys", title: "Keys", mono: true }
      ], asArray(L.auditAreas), { csvName: "audit_areas_" + HN + ".csv" }) },
      { title: "Audit events by key (audit.log)", content: dataTable([{ key: "Key", title: "Key", mono: true }, { key: "Count", title: "Events", sortVal: function (r) { return Number(r.Count) || 0; } }], asArray(L.auditKeys), { noDetail: true }) },
      { title: "Security agents (EDR / AV / HIDS / log forwarders)", content: dataTable([
        { key: "Product", title: "Product" }, { key: "Role", title: "Role" },
        { key: "Status", title: "Status", render: function (r) { return pill(r.Status, r.Status === "Running" ? "Passed" : "Medium"); } }, { key: "Path", title: "Install folder", mono: true }
      ], asArray(L.agents)), note: "Detected from running processes, executable paths and install folders of about 35 known products. An unknown or renamed agent is not recognised." },
      { title: "Log forwarding destinations", content: dataTable([{ key: "Agent", title: "Agent" }, { key: "AgentRunning", title: "Running", render: function (r) { return yesNo(r.AgentRunning); } },
        { key: "Destination", title: "Destination", mono: true }, { key: "ConfigFile", title: "Configuration", mono: true }, { key: "Status", title: "Status" }], asArray(L.forwarders)) },
      { title: "Plain-text secrets in agent configurations", content: dataTable([{ key: "File", title: "File", mono: true }, { key: "Key", title: "Key (value never copied)" }], asArray(L.secrets)) },
      { title: "Log files", content: dataTable([{ key: "File", title: "File", mono: true }, { key: "SizeKB", title: "Size (KB)", sortVal: function (r) { return Number(r.SizeKB) || 0; } },
        { key: "LastModified", title: "Last written", nowrap: true }, { key: "AgeHours", title: "Age (h)", sortVal: function (r) { return Number(r.AgeHours) || 0; } },
        { key: "Mode", title: "Mode", mono: true }, { key: "Owner", title: "Owner" }], asArray(L.logFiles)) }
    ]);
  })();

