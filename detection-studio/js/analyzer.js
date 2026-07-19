"use strict";

/**
 * DSAnalyzer — language-agnostic detection-rule quality analyzer.
 *
 * Accepts pasted detection logic in KQL, SPL, Sigma YAML, Elastalert YAML,
 * or Lucene syntax and runs text-heuristic (case-insensitive) checks for
 * common false-positive and performance anti-patterns.
 *
 * Browser-global module: attaches to window.DSAnalyzer. No DOM access.
 * Works under Node with a `global.window = {}` shim.
 *
 * API:
 *   DSAnalyzer.analyze(text) => Finding[]
 *   Finding = { id, severity: "severe"|"amber"|"info"|"pass",
 *               icon, title, message, detail, evidence: string[] }
 */
window.DSAnalyzer = (function () {

  /* ------------------------------------------------------------------ *
   * RULE 1 — Broad native binaries without exclusion logic
   * ------------------------------------------------------------------ */

  // Core Windows utilities that flood SOC queues when monitored broadly.
  // Matches with or without the .exe suffix, as whole words only.
  var BINARY_RE = /\b(powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|wmic(?:\.exe)?|msiexec(?:\.exe)?|rundll32(?:\.exe)?)\b/gi;

  // Exclusion / negation constructs across KQL, SPL, Sigma, Elastalert, Lucene.
  // Any single match means the author has SOME baseline exclusion logic.
  var EXCLUSION_DETECTORS = [
    { re: /!=/,                 label: "'!=' negated comparison" },
    { re: /!has/i,              label: "'!has' KQL negation" },
    { re: /!contains/i,         label: "'!contains' KQL negation" },
    { re: /!in\b/i,             label: "'!in' KQL negation" },
    { re: /!startswith/i,       label: "'!startswith' KQL negation" },
    { re: /!endswith/i,         label: "'!endswith' KQL negation" },
    { re: /!~/,                 label: "'!~' negated match" },
    { re: /\bnot\b/i,           label: "standalone NOT operator (KQL/SPL/Sigma condition)" },
    { re: /^\s*filter\w*:/im,   label: "Sigma 'filter*:' section" },
    { re: /^\s*exclusion\w*:/im, label: "'exclusion*:' YAML key" },
    { re: /(^|[\s(])-[A-Za-z_][\w.]*:/m, label: "Lucene '-field:' negation" }
  ];

  function findBroadBinaries(text) {
    var seen = {};
    var matches = [];
    var m;
    BINARY_RE.lastIndex = 0;
    while ((m = BINARY_RE.exec(text)) !== null) {
      var key = m[1].toLowerCase();
      if (!seen[key]) {
        seen[key] = true;
        matches.push(m[1]);
      }
    }
    return matches;
  }

  function findExclusionConstructs(text) {
    var hits = [];
    for (var i = 0; i < EXCLUSION_DETECTORS.length; i++) {
      if (EXCLUSION_DETECTORS[i].re.test(text)) {
        hits.push(EXCLUSION_DETECTORS[i].label);
      }
    }
    return hits;
  }

  /* ------------------------------------------------------------------ *
   * RULE 2 — Overly broad network matching
   * ------------------------------------------------------------------ */

  // Tokens that show the author constrained ports (suppresses the warning).
  var PORT_CONSTRAINT_RE = /\b(?:destination[._]?port|remote[._]?port|dst[._]?port|dest[._]?port|src[._]?port|source[._]?port|local[._]?port)\b/i;

  // Explicit deny-listed destinations also count as a boundary.
  var DENYLIST_RE = /\b(?:denylist|deny_list|blocklist|block_list|blacklist)\b/i;

  function detectBroadNetwork(text) {
    var evidence = [];
    var reasons = [];
    var m;

    // (a)+(b) IPv4 CIDR values with mask /0 .. /16 (incl. 0.0.0.0/0).
    // Mask regex is applied ONLY to values that already look like IP/CIDR.
    var cidrRe = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}\b/g;
    while ((m = cidrRe.exec(text)) !== null) {
      var mask = parseInt(m[0].split("/")[1], 10);
      if (/\/([0-9]|1[0-6])\b/.test("/" + mask)) {
        evidence.push(m[0]);
        reasons.push("CIDR mask /" + mask + " is broader than /16");
      }
    }

    // (b) any-IPv6 match.
    if (text.indexOf("::/0") !== -1) {
      evidence.push("::/0");
      reasons.push("'::/0' matches every IPv6 address");
    }

    // Sigma-style cidr modifiers with broad masks, e.g. `|cidr: 10.0.0.0/8`
    // are already covered by the IP-shaped regex above; still note the
    // modifier so the detail can mention it.
    if (/\|\s*cidr\b/i.test(text) && reasons.length > 0) {
      reasons.push("cidr modifier present with a broad mask");
    }

    // (c) wildcarded IP literal values, e.g. 10.* or 192.168.*
    var wildIpRe = /\b\d{1,3}(?:\.\d{1,3}){0,2}\.\*/g;
    while ((m = wildIpRe.exec(text)) !== null) {
      evidence.push(m[0]);
      reasons.push("wildcarded IP literal '" + m[0] + "'");
    }

    // (c) IP-ish field matched against a bare wildcard, e.g.
    // RemoteIP has "*"  /  destination.ip:*  /  src_ip = "*"
    var fieldWildRe = /\b(?:src|dst|dest|source|destination|remote|local)[._-]?ip\w*\s*(?:==|=~|[:=]|has|contains)\s*["']?\*/gi;
    while ((m = fieldWildRe.exec(text)) !== null) {
      evidence.push(m[0].trim());
      reasons.push("IP field matched against a bare wildcard");
    }

    return { evidence: evidence, reasons: reasons };
  }

  /* ------------------------------------------------------------------ *
   * RULE 3 — Empty / weak match values
   * ------------------------------------------------------------------ */

  function detectEmptyValues(text) {
    var evidence = [];
    var m;
    // == "" | = "" | : '' | : "" | ="" | :"" | Lucene field:""
    // Leading [^!<>] guard avoids counting != "" (a negation) twice.
    var re1 = /(?:^|[^!<>=])((?:==|=|:)\s*(?:""|''))/g;
    while ((m = re1.exec(text)) !== null) {
      evidence.push(m[1]);
    }
    // contains "" / has '' — operator forms with an empty operand.
    var re2 = /\b(?:contains|has|startswith|endswith|like)\s*(?:""|'')/gi;
    while ((m = re2.exec(text)) !== null) {
      evidence.push(m[0]);
    }
    return evidence;
  }

  function detectSingleCharValues(text) {
    var evidence = [];
    var m;
    // contains "a" / has 'x' — one unescaped character in quotes.
    var re1 = /\b(?:contains|has|like)\s*[:=]?\s*(["'])([^"'\\])\1/gi;
    while ((m = re1.exec(text)) !== null) {
      evidence.push(m[0]);
    }
    // Wildcard-surrounded single char, e.g. CommandLine=*x*  or  : "*x*"
    var re2 = /[=:~]\s*(["'])?\*([^*\s"'])\*\1?/g;
    while ((m = re2.exec(text)) !== null) {
      evidence.push(m[0].trim());
    }
    return evidence;
  }

  /* ------------------------------------------------------------------ *
   * Orchestration
   * ------------------------------------------------------------------ */

  function analyze(text) {
    if (typeof text !== "string" || text.trim() === "") {
      return [{
        id: "input-empty",
        severity: "info",
        icon: "ℹ️",
        title: "Awaiting detection logic",
        message: "Paste a detection rule or query to analyze.",
        detail: "Supported formats: KQL (Microsoft Sentinel / Defender), SPL " +
                "(Splunk), Sigma YAML, Elastalert YAML, and Lucene query " +
                "syntax. Analysis is text-heuristic and case-insensitive.",
        evidence: []
      }];
    }

    var findings = [];

    // ---- RULE 1: broad native binaries -----------------------------------
    var binaries = findBroadBinaries(text);
    if (binaries.length > 0) {
      var exclusions = findExclusionConstructs(text);
      if (exclusions.length === 0) {
        findings.push({
          id: "broad-binaries-no-exclusions",
          severity: "severe",
          icon: "⚠️",
          title: "SEVERE FALSE-POSITIVE RISK",
          message: "⚠️ SEVERE FALSE-POSITIVE RISK: Broad monitoring of core Windows utilities detected without administrative child/parent baseline exclusions. This rule will likely flood SOC queues.",
          detail: "Matched broad native binaries: " + binaries.join(", ") + ". " +
                  "These utilities are executed constantly by legitimate administrative " +
                  "and management tooling. Add concrete baseline exclusions, e.g. " +
                  "ParentImage != known admin/RMM tooling (SCCM/Intune agents, " +
                  "ScreenConnect, monitoring agents), constrain by IntegrityLevel, " +
                  "and exclude well-known signed-binary paths " +
                  "(C:\\Windows\\System32\\, vendor Program Files paths) so only " +
                  "anomalous invocation contexts alert.",
          evidence: binaries
        });
      } else {
        findings.push({
          id: "broad-binaries-with-exclusions",
          severity: "pass",
          icon: "✅",
          title: "Exclusion logic detected",
          message: "Broad binaries present but exclusion logic detected — verify coverage.",
          detail: "Matched binaries: " + binaries.join(", ") + ". Negation/exclusion " +
                  "constructs found: " + exclusions.join("; ") + ". Confirm the " +
                  "exclusions actually cover the noisy parent/child baseline " +
                  "(admin and RMM tooling) rather than a single narrow path.",
          evidence: binaries
        });
      }
    }

    // ---- RULE 2: broad network matching ----------------------------------
    var net = detectBroadNetwork(text);
    if (net.evidence.length > 0 &&
        !PORT_CONSTRAINT_RE.test(text) &&
        !DENYLIST_RE.test(text)) {
      findings.push({
        id: "broad-network-wildcards",
        severity: "amber",
        icon: "⚠️",
        title: "PERFORMANCE IMPACT WARNING",
        message: "⚠️ PERFORMANCE IMPACT WARNING: Broad network query formatting detected. Refine rule boundaries to target specific ports or anomalous communication states.",
        detail: "Triggered by: " + net.reasons.join("; ") + ". No port constraint " +
                "(DestinationPort / RemotePort / destination.port / dst_port) or " +
                "explicit deny-listed destinations were found to bound the search. " +
                "Broad IP ranges force the SIEM to scan enormous event volumes.",
        evidence: net.evidence
      });
    }

    // ---- RULE 3: empty / weak values -------------------------------------
    var empties = detectEmptyValues(text);
    if (empties.length > 0) {
      findings.push({
        id: "empty-value-match",
        severity: "amber",
        icon: "⚠️",
        title: "Empty match value",
        message: "⚠️ Empty-string matcher detected. This condition matches nearly everything or nothing deterministically.",
        detail: "Empty-string comparisons (== \"\", : '', field:\"\") either match " +
                "every event where the field exists, or silently match nothing, " +
                "depending on how the backend treats null vs empty. Replace with " +
                "an explicit isnull()/exists check or a concrete value.",
        evidence: empties
      });
    }
    var singles = detectSingleCharValues(text);
    if (singles.length > 0) {
      findings.push({
        id: "single-char-match",
        severity: "info",
        icon: "ℹ️",
        title: "Single-character match value",
        message: "ℹ️ Single-character match value detected — this matcher is almost certainly broader than intended.",
        detail: "One-character contains/wildcard values (e.g. contains \"a\", " +
                "CommandLine=*x*) match nearly every event containing that letter. " +
                "Use a longer, more specific token or an anchored pattern.",
        evidence: singles
      });
    }

    // ---- Nothing triggered: clean bill of health -------------------------
    if (findings.length === 0) {
      findings.push({
        id: "scan-pass",
        severity: "pass",
        icon: "✅",
        title: "Logic scan passed",
        message: "✅ No high-risk false-positive patterns detected.",
        detail: "Checks performed: (1) broad native-binary monitoring without " +
                "exclusion constructs (powershell/pwsh/cmd/wmic/msiexec/rundll32); " +
                "(2) overly broad network matching (CIDR /0–/16, 0.0.0.0/0, ::/0, " +
                "wildcarded IPs) without port constraints; (3) empty-string and " +
                "single-character match values.",
        evidence: []
      });
    }

    return findings;
  }

  return { analyze: analyze };
})();
