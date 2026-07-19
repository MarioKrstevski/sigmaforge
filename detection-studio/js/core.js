"use strict";
/* =============================================================================
   DSCore — shared AST contract, field dictionary, logsource schema matrix and
   heuristic logsource inference. Every other module codes against this.

   AST CONTRACT:
     GroupNode: { operator: "AND"|"OR", negated: bool, rules: [Node, ...] }
     LeafNode : { field, operator: "equals"|"contains"|"startswith"|"endswith"|
                         "wildcard"|"regex"|"gt"|"lt"|"gte"|"lte",
                  value: string|number|Array, negated: bool, known: bool }

   PARSE ENVELOPE:
     { ast, logsource: {product?, service?, category?, inferred?, reasons?},
       meta: {...}, notes: [string] }
   ============================================================================= */
window.DSCore = (function () {

  /* ---- Cross-platform field dictionary (canonical = Sigma taxonomy) ---- */
  const FIELD_MAP = [
    { sigma: "CommandLine",         kql: "ProcessCommandLine",                 spl: "CommandLine",         es: "process.command_line" },
    { sigma: "Image",               kql: "FolderPath",                         spl: "Image",               es: "process.executable" },
    { sigma: "OriginalFileName",    kql: "ProcessVersionInfoOriginalFileName", spl: "OriginalFileName",    es: "process.pe.original_file_name" },
    { sigma: "ParentImage",         kql: "InitiatingProcessFolderPath",        spl: "ParentImage",         es: "process.parent.executable" },
    { sigma: "ParentCommandLine",   kql: "InitiatingProcessCommandLine",       spl: "ParentCommandLine",   es: "process.parent.command_line" },
    { sigma: "User",                kql: "AccountName",                        spl: "User",                es: "user.name" },
    { sigma: "IntegrityLevel",      kql: "ProcessIntegrityLevel",              spl: "IntegrityLevel",      es: "process.integrity_level" },
    { sigma: "TargetFilename",      kql: "FolderPath",                         spl: "TargetFilename",      es: "file.path" },
    { sigma: "DestinationIp",       kql: "RemoteIP",                           spl: "DestinationIp",       es: "destination.ip" },
    { sigma: "DestinationPort",     kql: "RemotePort",                         spl: "DestinationPort",     es: "destination.port" },
    { sigma: "DestinationHostname", kql: "RemoteUrl",                          spl: "DestinationHostname", es: "destination.domain" },
    { sigma: "SourceIp",            kql: "LocalIP",                            spl: "SourceIp",            es: "source.ip" },
    { sigma: "SourcePort",          kql: "LocalPort",                          spl: "SourcePort",          es: "source.port" },
    { sigma: "Protocol",            kql: "Protocol",                           spl: "Protocol",            es: "network.transport" },
    { sigma: "QueryName",           kql: "RemoteUrl",                          spl: "QueryName",           es: "dns.question.name" },
    { sigma: "TargetObject",        kql: "RegistryKey",                        spl: "TargetObject",        es: "registry.path" },
    { sigma: "Details",             kql: "RegistryValueData",                  spl: "Details",             es: "registry.data.strings" },
    { sigma: "ImageLoaded",         kql: "FolderPath",                         spl: "ImageLoaded",         es: "dll.path" },
    { sigma: "ScriptBlockText",     kql: "AdditionalFields",                   spl: "ScriptBlockText",     es: "powershell.file.script_block_text" }
  ];
  const KQL_FILENAME = "FileName";
  const F_INITIATED  = "Initiated";
  const ES_PROCESS_NAME = "process.name";

  /* ---- Logsource schema matrix ----
     Keyed by (category, product [, service]). Platform columns:
       kqlTable      — Microsoft Sentinel / Defender XDR table. NOTE: MDE uses
                       the SAME Device* tables for windows, linux AND macos.
       splSourcetype/eventCode — Splunk source
       esIndex/esCategory/esType — Elastic (ECS)
       note          — caveat the emitter should surface to the user            */
  const SYSMON_WIN = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational";
  const SYSMON_LNX = "Syslog:Linux-Sysmon/Operational";
  const PS_OPLOG   = "XmlWinEventLog:Microsoft-Windows-PowerShell/Operational";
  const WB = "winlogbeat-*", AB = "auditbeat-*";

  const LOGSOURCE_MAP = [
    /* -------- Windows endpoint (Sysmon EIDs) -------- */
    { category: "process_creation",   product: "windows", kqlTable: "DeviceProcessEvents",   splSourcetype: SYSMON_WIN, eventCode: "1",    esIndex: WB, esCategory: "process",  esType: "start" },
    { category: "network_connection", product: "windows", kqlTable: "DeviceNetworkEvents",   splSourcetype: SYSMON_WIN, eventCode: "3",    esIndex: WB, esCategory: "network",  esType: "connection" },
    { category: "driver_load",        product: "windows", kqlTable: "DeviceEvents",          splSourcetype: SYSMON_WIN, eventCode: "6",    esIndex: WB, esCategory: "driver",   esType: "start" },
    { category: "image_load",         product: "windows", kqlTable: "DeviceImageLoadEvents", splSourcetype: SYSMON_WIN, eventCode: "7",    esIndex: WB, esCategory: "library",  esType: "start" },
    { category: "create_remote_thread", product: "windows", kqlTable: "DeviceEvents",        splSourcetype: SYSMON_WIN, eventCode: "8",    esIndex: WB, esCategory: "process",  esType: "access" },
    { category: "process_access",     product: "windows", kqlTable: "DeviceEvents",          splSourcetype: SYSMON_WIN, eventCode: "10",   esIndex: WB, esCategory: "process",  esType: "access" },
    { category: "file_event",         product: "windows", kqlTable: "DeviceFileEvents",      splSourcetype: SYSMON_WIN, eventCode: "11",   esIndex: WB, esCategory: "file",     esType: "creation" },
    { category: "file_change",        product: "windows", kqlTable: "DeviceFileEvents",      splSourcetype: SYSMON_WIN, eventCode: "2",    esIndex: WB, esCategory: "file",     esType: "change" },
    { category: "file_delete",        product: "windows", kqlTable: "DeviceFileEvents",      splSourcetype: SYSMON_WIN, eventCode: "23",   esIndex: WB, esCategory: "file",     esType: "deletion" },
    { category: "registry_event",     product: "windows", kqlTable: "DeviceRegistryEvents",  splSourcetype: SYSMON_WIN, eventCode: "12",   esIndex: WB, esCategory: "registry", esType: "change" },
    { category: "registry_add",       product: "windows", kqlTable: "DeviceRegistryEvents",  splSourcetype: SYSMON_WIN, eventCode: "12",   esIndex: WB, esCategory: "registry", esType: "creation" },
    { category: "registry_set",       product: "windows", kqlTable: "DeviceRegistryEvents",  splSourcetype: SYSMON_WIN, eventCode: "13",   esIndex: WB, esCategory: "registry", esType: "change" },
    { category: "registry_delete",    product: "windows", kqlTable: "DeviceRegistryEvents",  splSourcetype: SYSMON_WIN, eventCode: "12",   esIndex: WB, esCategory: "registry", esType: "deletion" },
    { category: "registry_rename",    product: "windows", kqlTable: "DeviceRegistryEvents",  splSourcetype: SYSMON_WIN, eventCode: "14",   esIndex: WB, esCategory: "registry", esType: "change" },
    { category: "pipe_created",       product: "windows", kqlTable: "DeviceEvents",          splSourcetype: SYSMON_WIN, eventCode: "17",   esIndex: WB, esCategory: "process",  esType: "access" },
    { category: "wmi_event",          product: "windows", kqlTable: "DeviceEvents",          splSourcetype: SYSMON_WIN, eventCode: "19",   esIndex: WB, esCategory: "process",  esType: "start" },
    { category: "dns_query",          product: "windows", kqlTable: "DeviceEvents",          splSourcetype: SYSMON_WIN, eventCode: "22",   esIndex: WB, esCategory: "network",  esType: "protocol" },
    { category: "ps_script",          product: "windows", kqlTable: "DeviceEvents",          splSourcetype: PS_OPLOG,   eventCode: "4104", esIndex: WB, esCategory: "process",  esType: "info" },
    { category: "ps_module",          product: "windows", kqlTable: "DeviceEvents",          splSourcetype: PS_OPLOG,   eventCode: "4103", esIndex: WB, esCategory: "process",  esType: "info" },
    { category: "logon",              product: "windows", kqlTable: "DeviceLogonEvents",     splSourcetype: "WinEventLog:Security", eventCode: "4624", esIndex: WB, esCategory: "authentication", esType: "start" },
    { product: "windows", service: "security",    kqlTable: "SecurityEvent", splSourcetype: "WinEventLog:Security",    esIndex: WB, esCategory: "authentication" },
    { product: "windows", service: "system",      kqlTable: "Event",         splSourcetype: "WinEventLog:System",      esIndex: WB, esCategory: "host" },
    { product: "windows", service: "application", kqlTable: "Event",         splSourcetype: "WinEventLog:Application", esIndex: WB, esCategory: "host" },
    { category: "antivirus", product: "windows", service: "windefend", kqlTable: "SecurityAlert", splSourcetype: "ms:defender:atp:alerts", esIndex: "logs-endpoint.alerts-*", esCategory: "malware",
      note: "Defender AV telemetry — verify your ingest pipeline names" },

    /* -------- Linux endpoint (Sysmon for Linux / auditd) -------- */
    { category: "process_creation",   product: "linux", kqlTable: "DeviceProcessEvents", splSourcetype: SYSMON_LNX, eventCode: "1",  esIndex: AB, esCategory: "process", esType: "start",
      note: "Splunk: Sysmon for Linux; auditd alternative: sourcetype=linux:audit type=EXECVE" },
    { category: "network_connection", product: "linux", kqlTable: "DeviceNetworkEvents", splSourcetype: SYSMON_LNX, eventCode: "3",  esIndex: AB, esCategory: "network", esType: "connection" },
    { category: "file_event",         product: "linux", kqlTable: "DeviceFileEvents",    splSourcetype: SYSMON_LNX, eventCode: "11", esIndex: AB, esCategory: "file",    esType: "creation" },
    { category: "dns_query",          product: "linux", kqlTable: "DeviceEvents",        splSourcetype: SYSMON_LNX, eventCode: "22", esIndex: AB, esCategory: "network", esType: "protocol" },
    { product: "linux", service: "auditd",  kqlTable: "Syslog", splSourcetype: "linux:audit",  esIndex: AB, esCategory: "process",
      note: "Sentinel ingests auditd via Syslog/AUOMS — adjust table if you use a custom connector" },
    { product: "linux", service: "sshd",    kqlTable: "Syslog", splSourcetype: "linux_secure", esIndex: "filebeat-*", esCategory: "authentication", esType: "start" },
    { product: "linux", service: "syslog",  kqlTable: "Syslog", splSourcetype: "syslog",       esIndex: "filebeat-*", esCategory: "host" },
    { category: "logon", product: "linux",  kqlTable: "DeviceLogonEvents", splSourcetype: "linux_secure", esIndex: AB, esCategory: "authentication", esType: "start" },

    /* -------- macOS endpoint (MDE covers macOS; Splunk commonly osquery) -------- */
    { category: "process_creation",   product: "macos", kqlTable: "DeviceProcessEvents", splSourcetype: "osquery:results", esIndex: "logs-endpoint.events.process-*", esCategory: "process", esType: "start",
      note: "macOS: MDE uses the same DeviceProcessEvents table; Splunk mapping assumes osquery process_events — adjust to your macOS telemetry source" },
    { category: "network_connection", product: "macos", kqlTable: "DeviceNetworkEvents", splSourcetype: "osquery:results", esIndex: "logs-endpoint.events.network-*", esCategory: "network", esType: "connection",
      note: "macOS network telemetry via osquery/Elastic Endpoint — verify source" },
    { category: "file_event",         product: "macos", kqlTable: "DeviceFileEvents",    splSourcetype: "osquery:results", esIndex: "logs-endpoint.events.file-*",    esCategory: "file",    esType: "creation",
      note: "macOS file telemetry via osquery/Elastic Endpoint — verify source" },

    /* -------- Cloud / SaaS products -------- */
    { product: "aws",   service: "cloudtrail",   kqlTable: "AWSCloudTrail", splSourcetype: "aws:cloudtrail",         esIndex: "logs-aws.cloudtrail-*",     esCategory: "iam" },
    { product: "azure", service: "activitylogs", kqlTable: "AzureActivity", splSourcetype: "azure:monitor:activity", esIndex: "logs-azure.activitylogs-*", esCategory: "configuration" },
    { product: "azure", service: "signinlogs",   kqlTable: "SigninLogs",    splSourcetype: "azure:monitor:aad",      esIndex: "logs-azure.signinlogs-*",   esCategory: "authentication", esType: "start" },
    { product: "m365",  service: "audit",        kqlTable: "OfficeActivity", splSourcetype: "o365:management:activity", esIndex: "logs-o365.audit-*",      esCategory: "iam" },
    { product: "okta",  service: "okta",         kqlTable: "Okta_CL",       splSourcetype: "OktaIM2:log",            esIndex: "logs-okta.system-*",        esCategory: "authentication" },
    { product: "gcp",   service: "gcp.audit",    kqlTable: "GCPAuditLogs",  splSourcetype: "google:gcp:pubsub:message", esIndex: "logs-gcp.audit-*",       esCategory: "configuration" },

    /* -------- Generic infrastructure categories -------- */
    { category: "webserver", kqlTable: "W3CIISLog",         splSourcetype: "access_combined", esIndex: "filebeat-*", esCategory: "web" },
    { category: "proxy",     kqlTable: "CommonSecurityLog", splSourcetype: "squid:access",    esIndex: "filebeat-*", esCategory: "web",
      note: "Proxy logs vary by vendor — CommonSecurityLog assumes CEF ingestion" },
    { category: "firewall",  kqlTable: "CommonSecurityLog", splSourcetype: "cisco:asa",       esIndex: "filebeat-*", esCategory: "network",
      note: "Firewall logs vary by vendor — CommonSecurityLog assumes CEF ingestion" },
    { category: "dns",       kqlTable: "DnsEvents",         splSourcetype: "named:queries",   esIndex: "filebeat-*", esCategory: "network", esType: "protocol" }
  ];

  /* ---- Weighted logsource resolution ----
     hint: any of {category, product, service, kqlTable, eventCode, sourcetype,
     esCategory, esIndex}. Best-scoring row wins; exact product match is worth
     more than the windows default, so macos/linux rules land on their rows. */
  function findLogsource(hint) {
    let best = null, bestScore = 0;
    for (const r of LOGSOURCE_MAP) {
      let s = 0;
      if (hint.category && r.category === hint.category) s += 4;
      if (hint.category && r.category && r.category !== hint.category) s -= 6;
      if (hint.product && r.product === hint.product) s += 3;
      if (hint.product && r.product && r.product !== hint.product) s -= 2;
      if (hint.service && r.service === hint.service) s += 3;
      if (hint.kqlTable && r.kqlTable && r.kqlTable.toLowerCase() === String(hint.kqlTable).toLowerCase()) s += 3;
      if (hint.eventCode && r.eventCode === String(hint.eventCode)) s += 3;
      if (hint.sourcetype && r.splSourcetype && r.splSourcetype.toLowerCase() === String(hint.sourcetype).toLowerCase()) s += 3;
      if (hint.esCategory && r.esCategory === hint.esCategory) s += 2;
      if (hint.esIndex && r.esIndex && r.esIndex.toLowerCase() === String(hint.esIndex).toLowerCase()) s += 2;
      if (!hint.product && r.product === "windows") s += 1; // default OS
      if (s > bestScore) { bestScore = s; best = r; }
    }
    return best;
  }

  /* ---- Heuristic logsource inference ("figure out where this query lives")
     Scores category votes from FIELD usage and product votes from VALUE shapes.
     Returns { category, product, confidence: "high"|"medium"|"low", reasons[] }.
     Callers merge this into envelope.logsource when the query itself carries
     no logsource metadata (KQL/SPL/Lucene almost never do).                  */
  const CATEGORY_VOTES = {
    DestinationPort: ["network_connection", 3], DestinationIp: ["network_connection", 3],
    SourceIp: ["network_connection", 2], SourcePort: ["network_connection", 2],
    DestinationHostname: ["network_connection", 2], Protocol: ["network_connection", 2],
    Initiated: ["network_connection", 3],
    TargetObject: ["registry_event", 4], Details: ["registry_event", 2],
    TargetFilename: ["file_event", 3],
    QueryName: ["dns_query", 4],
    ImageLoaded: ["image_load", 4],
    ScriptBlockText: ["ps_script", 4],
    CommandLine: ["process_creation", 2], Image: ["process_creation", 2],
    ParentImage: ["process_creation", 2], ParentCommandLine: ["process_creation", 2],
    OriginalFileName: ["process_creation", 2], IntegrityLevel: ["process_creation", 1]
  };
  const PRODUCT_SIGNALS = [
    { re: /^[a-z]:\\|\\\\|\.exe\b|\.dll\b|\.ps1\b|\.bat\b|^hk(?:lm|cu|cr|u)\b|ntoskrnl|svchost|wininet/i, product: "windows", w: 3, why: "Windows path/extension" },
    { re: /\/users\/|\/library\/|com\.apple\.|\.plist\b|\bdscl\b|\bdscacheutil\b|\blaunchctl\b|\bosascript\b|\bplutil\b|\/applications\//i, product: "macos", w: 3, why: "macOS path/binary" },
    { re: /\/etc\/|\/var\/|\/usr\/(?:s?bin|lib|share|local)|\/opt\/|\/tmp\/|\bsystemd\b|\bcrontab\b|\bbash\b|\/proc\/|\bchmod\b|\bsudoers\b/i, product: "linux", w: 2, why: "Unix path/binary" },
    { re: /^\/[^ ]*/, product: "linux", w: 1, why: "absolute Unix path" }
  ];
  function inferLogsource(ast, opts) {
    opts = opts || {};
    const cat = {}, prod = {}, reasons = [];
    const vote = (m, k, w, why) => { m[k] = (m[k] || 0) + w; if (why) reasons.push(why); };
    walkLeaves(ast, l => {
      const cv = CATEGORY_VOTES[l.field];
      if (cv) vote(cat, cv[0], cv[1], l.field + " → " + cv[0]);
      for (const v of asArray(l.value)) {
        if (typeof v !== "string") continue;
        for (const sig of PRODUCT_SIGNALS) {
          if (sig.re.test(v)) { vote(prod, sig.product, sig.w, sig.why + " ('" + String(v).slice(0, 30) + "')"); break; }
        }
      }
      if (l.field === "TargetObject" || l.field === "Details") vote(prod, "windows", 4, "registry fields are Windows-only");
    });
    const top = m => Object.keys(m).sort((a, b) => m[b] - m[a])[0] || null;
    const margin = (m, k) => { const s = Object.keys(m).map(x => m[x]).sort((a, b) => b - a); return k && s.length ? s[0] - (s[1] || 0) : 0; };
    const category = opts.category || top(cat);
    const product  = opts.product  || top(prod) || (category ? "windows" : null);
    const conf = (margin(cat, category) >= 3 || opts.category) && (margin(prod, product) >= 2 || opts.product)
      ? "high" : (category || product) ? "medium" : "low";
    return { category, product, confidence: conf, reasons: [...new Set(reasons)].slice(0, 6) };
  }

  /* ---- AST constructors / predicates / utils (unchanged contract) ---- */
  const group = (operator, rules, negated) => ({ operator: operator, rules: rules, negated: !!negated });
  const leaf  = (field, operator, value, negated, known) =>
    ({ field: field, operator: operator, value: value, negated: !!negated, known: known !== false });
  const isGroup = n => !!n && Array.isArray(n.rules);
  const isLeaf  = n => !!n && !Array.isArray(n.rules) && typeof n.field === "string";

  function toCanonical(name, from) {
    if (from === "sigma") {
      const hit = FIELD_MAP.find(f => f.sigma.toLowerCase() === name.toLowerCase());
      return { name: hit ? hit.sigma : name, known: !!hit || name === F_INITIATED };
    }
    const hit = FIELD_MAP.find(f => f[from] && f[from].toLowerCase() === name.toLowerCase());
    if (hit) return { name: hit.sigma, known: true };
    if (from === "spl" && name.toLowerCase() === F_INITIATED.toLowerCase()) return { name: F_INITIATED, known: true };
    return { name: name, known: false };
  }
  function fromCanonical(name, to) {
    const hit = FIELD_MAP.find(f => f.sigma.toLowerCase() === name.toLowerCase());
    if (hit && hit[to]) return { name: hit[to], known: true };
    if (name === F_INITIATED && to === "spl") return { name: F_INITIATED, known: true };
    return { name: name, known: false };
  }

  const isNum = v => typeof v === "number" || /^\d+$/.test(String(v).trim());
  const asArray = v => Array.isArray(v) ? v : [v];

  function walkLeaves(node, fn) {
    if (!node) return;
    if (isLeaf(node)) { fn(node); return; }
    if (isGroup(node)) node.rules.forEach(r => walkLeaves(r, fn));
  }

  function normalize(node) {
    if (!node) return null;
    if (isLeaf(node)) return node;
    let rules = node.rules.map(normalize).filter(Boolean);
    rules = rules.flatMap(r =>
      (isGroup(r) && !r.negated && r.operator === node.operator) ? r.rules : [r]);
    if (node.operator === "OR") {
      const merged = [];
      for (const r of rules) {
        const twin = isLeaf(r) && !r.negated && merged.find(m =>
          isLeaf(m) && !m.negated && m.field === r.field && m.operator === r.operator);
        if (twin) twin.value = asArray(twin.value).concat(asArray(r.value));
        else merged.push(isLeaf(r) ? leaf(r.field, r.operator, r.value, r.negated, r.known) : r);
      }
      rules = merged;
    }
    if (!rules.length) return null;
    if (rules.length === 1 && !node.negated) return rules[0];
    return group(node.operator, rules, node.negated);
  }

  return {
    FIELD_MAP, LOGSOURCE_MAP, SYSMON_WIN, SYSMON_LNX,
    KQL_FILENAME, F_INITIATED, ES_PROCESS_NAME,
    group, leaf, isGroup, isLeaf,
    toCanonical, fromCanonical, findLogsource, inferLogsource,
    isNum, asArray, walkLeaves, normalize
  };
})();
