"use strict";
/* =============================================================================
   DSEmitters — render a DSCore parse envelope into Sigma / KQL / SPL /
   Elastalert2 / raw Lucene rule text.

   Every emitter: (envelope, metaCtx) => string
     envelope = { ast, logsource, meta, notes }   (see core.js contract)
     metaCtx  = Metadata Context Panel values
                { product, service, category, title, description }
                (all optional strings; "" = unset). metaCtx overrides/fills
                envelope.logsource + envelope.meta (enrichment rule).

   KQL / SPL / Lucene share ONE recursive renderNode(node, profile, ctx)
   walker driven by language profiles. Sigma is structural YAML (named
   selections + condition expression), so it uses a dedicated builder that
   maps the same AST onto Sigma detection semantics.
   ============================================================================= */
window.DSEmitters = (function () {

  const C = (typeof DSCore !== "undefined" && DSCore) ? DSCore : window.DSCore;

  const FIXME = "# FIXME: Verify Field Mapping";

  /* ------------------------------------------------------------------ */
  /* Shared helpers                                                      */
  /* ------------------------------------------------------------------ */

  function pick() {
    for (let i = 0; i < arguments.length; i++) {
      const v = arguments[i];
      if (v !== undefined && v !== null && String(v) !== "") return v;
    }
    return "";
  }

  const uniq = a => a.filter((v, i) => a.indexOf(v) === i);

  function resolveLogsource(envelope, mc) {
    const ls = (envelope && envelope.logsource) || {};
    return {
      product:  pick(mc.product,  ls.product),
      service:  pick(mc.service,  ls.service),
      category: pick(mc.category, ls.category)
    };
  }

  /* Product-aware resolution: pass the full (metaCtx-overridden) hint so
     exact product rows (macos/linux/cloud) beat the windows default.      */
  function rowFor(ls) {
    if (!ls.category && !ls.product && !ls.service) return null;
    return C.findLogsource({ category: ls.category, product: ls.product, service: ls.service });
  }

  /* When the resolved row's product differs from the requested product the
     scorer fell back to another OS mapping — surface that to the user.     */
  function fallbackNote(ls, row) {
    if (row && ls.product && row.product && row.product !== ls.product) {
      return "Requested product '" + ls.product + "' has no dedicated mapping here; fell back to the " + row.product + " row - verify";
    }
    return null;
  }

  /* event.category / event.type prefix for ECS-backed outputs; cloud rows
     may carry esCategory only, so each part is optional.                   */
  function esPrefix(row) {
    if (!row) return "";
    const p = [];
    if (row.esCategory) p.push("event.category:" + row.esCategory);
    if (row.esType)     p.push("event.type:" + row.esType);
    return p.join(" AND ");
  }

  function todayISO() {
    const d = new Date();
    const p = n => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate());
  }

  function uuidv4() {
    let bytes;
    const cr = (typeof crypto !== "undefined" && crypto && crypto.getRandomValues) ? crypto
             : (typeof window !== "undefined" && window.crypto && window.crypto.getRandomValues) ? window.crypto
             : null;
    if (cr) { bytes = new Uint8Array(16); cr.getRandomValues(bytes); }
    else { bytes = []; for (let i = 0; i < 16; i++) bytes.push(Math.floor(Math.random() * 256)); }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const h = [];
    for (let i = 0; i < 16; i++) h.push(bytes[i].toString(16).padStart(2, "0"));
    return h.slice(0, 4).join("") + "-" + h.slice(4, 6).join("") + "-" +
           h.slice(6, 8).join("") + "-" + h.slice(8, 10).join("") + "-" + h.slice(10, 16).join("");
  }

  const allNum = vals => vals.length > 0 && vals.every(v => C.isNum(v));

  /* value-list rendering: positive leaf w/ array = OR of parts;
     a NEGATED leaf w/ array = AND of the negated parts (De Morgan). */
  function multi(vals, render, andJoin) {
    const parts = vals.map(render);
    return parts.length === 1 ? parts[0] : "(" + parts.join(andJoin ? " and " : " or ") + ")";
  }

  const escRe = s => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const wildToRegex = v => String(v).split("*").map(escRe).join(".*");

  /* is the whole string already wrapped by one balanced paren pair?
     (mis-detection from parens inside quotes only ever falls back to
     adding an extra pair — never drops needed parens)                  */
  function isWrapped(t) {
    if (!t || t.charAt(0) !== "(" || t.charAt(t.length - 1) !== ")") return false;
    let d = 0;
    for (let i = 0; i < t.length; i++) {
      if (t.charAt(i) === "(") d++;
      else if (t.charAt(i) === ")") { d--; if (d === 0) return i === t.length - 1; }
    }
    return false;
  }
  const negWrap = (kw, t) => isWrapped(t) ? kw + " " + t : kw + " (" + t + ")";

  /* split a wildcard pattern into a simpler operator when possible */
  function splitWild(v) {
    const s = String(v);
    const lead = s.charAt(0) === "*", trail = s.length > 1 && s.charAt(s.length - 1) === "*";
    const core = s.replace(/^\*+/, "").replace(/\*+$/, "");
    if (core.indexOf("*") !== -1) return null;
    if (lead && trail) return { op: "contains", v: core };
    if (trail) return { op: "startswith", v: core };
    if (lead) return { op: "endswith", v: core };
    return { op: "equals", v: core };
  }

  /* ------------------------------------------------------------------ */
  /* ONE shared recursive tree walker, driven by language profiles       */
  /* ------------------------------------------------------------------ */

  function renderNode(node, profile, ctx) { return rn(node, profile, ctx, null, 0); }

  function rn(node, profile, ctx, parentOp, depth) {
    if (!node) return "";
    if (C.isLeaf(node)) return profile.leaf(node, ctx);
    const parts = [];
    for (const r of node.rules) {
      let t = rn(r, profile, ctx, node.operator, depth + 1);
      if (!t) continue;
      if (C.isGroup(r) && !r.negated && profile.childParens(r, node, depth)) t = "(" + t + ")";
      parts.push(t);
    }
    let text = parts.join(profile.joiner(node.operator, depth));
    if (node.negated) text = profile.negGroup(text);
    return text;
  }

  /* ------------------------------------------------------------------ */
  /* KQL profile                                                         */
  /* ------------------------------------------------------------------ */

  const kqlStr = v => '"' + String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  const kqlVal = v => C.isNum(v) ? String(v).trim() : kqlStr(v);

  function kqlLeaf(l, ctx) {
    let vals = C.asArray(l.value);
    let op = l.operator;
    const neg = !!l.negated;

    /* Special: Sysmon Initiated flag has no KQL field */
    if (l.field === C.F_INITIATED && op === "equals") {
      const truthy = String(vals[0]).toLowerCase() !== "false" && String(vals[0]) !== "0";
      return 'ActionType ' + ((truthy !== neg) ? "==" : "!=") + ' "ConnectionSuccess"';
    }

    /* wildcard: reduce to contains/startswith/endswith when possible */
    if (op === "wildcard") {
      const w = (vals.length === 1) ? splitWild(vals[0]) : null;
      if (w) { op = w.op; vals = [w.v]; }
      else { op = "regex"; vals = vals.map(wildToRegex); }
    }

    /* Special: Image endswith bare name (no path separator) reads better
       as FileName =~ "name"                                             */
    if (l.field === "Image" && op === "endswith" && vals.length === 1 &&
        !/[\\\/]/.test(String(vals[0]))) {
      return C.KQL_FILENAME + " " + (neg ? "!~ " : "=~ ") + kqlStr(vals[0]);
    }

    const fi = C.fromCanonical(l.field, "kql");
    if (!fi.known) ctx.fixme.push(l.field);
    const f = fi.name;

    switch (op) {
      case "equals":
        if (vals.length > 1) {
          if (allNum(vals)) return f + (neg ? " !in (" : " in (") + vals.map(kqlVal).join(", ") + ")";
          return f + (neg ? " !in~ (" : " in~ (") + vals.map(kqlStr).join(", ") + ")";
        }
        if (C.isNum(vals[0])) return f + (neg ? " != " : " == ") + kqlVal(vals[0]);
        return f + (neg ? " != " : " =~ ") + kqlStr(vals[0]);
      case "contains":
        if (vals.length > 1) return f + (neg ? " !has_any (" : " has_any (") + vals.map(kqlStr).join(", ") + ")";
        return f + (neg ? " !has " : " has ") + kqlStr(vals[0]);
      case "startswith":
        return multi(vals, v => f + (neg ? " !startswith " : " startswith ") + kqlStr(v), neg);
      case "endswith":
        return multi(vals, v => f + (neg ? " !endswith " : " endswith ") + kqlStr(v), neg);
      case "regex":
        return multi(vals, v => neg ? "not (" + f + " matches regex " + kqlStr(v) + ")"
                                    : f + " matches regex " + kqlStr(v), neg);
      case "gt": case "lt": case "gte": case "lte": {
        const sym = neg ? { gt: "<=", lt: ">=", gte: "<", lte: ">" }[op]
                        : { gt: ">",  lt: "<",  gte: ">=", lte: "<=" }[op];
        return multi(vals, v => f + " " + sym + " " + kqlVal(v), neg);
      }
      default:
        return f + (neg ? " != " : " == ") + kqlVal(vals[0]);
    }
  }

  const kqlProfile = {
    joiner: op => op === "OR" ? " or " : " and ",
    childParens: (child, parent) => child.operator !== parent.operator,
    negGroup: t => negWrap("not", t),
    leaf: kqlLeaf
  };

  /* ------------------------------------------------------------------ */
  /* SPL profile                                                         */
  /* ------------------------------------------------------------------ */

  const splStr = v => '"' + String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  const splVal = v => C.isNum(v) ? String(v).trim() : splStr(v);

  function splLeaf(l, ctx) {
    const fi = C.fromCanonical(l.field, "spl");
    if (!fi.known) ctx.fixme.push(l.field);
    const f = fi.name;
    const vals = C.asArray(l.value);
    const neg = l.negated ? "NOT " : "";
    const WRAP = { equals: ["", ""], wildcard: ["", ""], contains: ["*", "*"],
                   startswith: ["", "*"], endswith: ["*", ""] };
    switch (l.operator) {
      case "equals": case "wildcard": case "contains": case "startswith": case "endswith": {
        const w = WRAP[l.operator];
        const mk = v => (l.operator === "equals" && C.isNum(v)) ? splVal(v)
                                                                : splStr(w[0] + String(v) + w[1]);
        if (vals.length > 1) return neg + f + " IN (" + vals.map(mk).join(", ") + ")";
        return neg + f + "=" + mk(vals[0]);
      }
      case "regex":
        ctx.notes.push("SPL: regex on " + f + " approximated with a wildcard match");
        if (vals.length > 1) return neg + f + " IN (" + vals.map(v => splStr("*" + String(v) + "*")).join(", ") + ")";
        return neg + f + "=" + splStr("*" + String(vals[0]) + "*");
      case "gt": case "lt": case "gte": case "lte": {
        const sym = { gt: ">", lt: "<", gte: ">=", lte: "<=" }[l.operator];
        return neg + f + sym + splVal(vals[0]);
      }
      default:
        return neg + f + "=" + splVal(vals[0]);
    }
  }

  const splProfile = {
    joiner: (op, depth) => op === "OR" ? " OR " : (depth === 0 ? " " : " AND "),
    childParens: () => true,   /* parens around every nested group */
    negGroup: t => negWrap("NOT", t),
    leaf: splLeaf
  };

  /* ------------------------------------------------------------------ */
  /* Elastalert / Lucene profile                                         */
  /* ------------------------------------------------------------------ */

  /* minimal Lucene escaping: backslashes, plus : / and spaces inside
     unquoted terms                                                      */
  const esTerm = v => String(v).replace(/\\/g, "\\\\").replace(/([:\/ ])/g, "\\$1");
  function esVal(v) {
    if (C.isNum(v)) return String(v).trim();
    const s = String(v);
    if (/\s/.test(s)) return '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
    return esTerm(s);
  }

  function esLeaf(l, ctx) {
    const vals = C.asArray(l.value);
    const neg = l.negated ? "NOT " : "";

    /* Special: Sysmon Initiated flag -> ECS network.direction */
    if (l.field === C.F_INITIATED && l.operator === "equals") {
      const truthy = String(vals[0]).toLowerCase() !== "false" && String(vals[0]) !== "0";
      return ((truthy !== !!l.negated) ? "" : "NOT ") + "network.direction:outbound";
    }
    /* Special: Image endswith bare name -> process.name */
    if (l.field === "Image" && l.operator === "endswith" && vals.length === 1 &&
        !/[\\\/]/.test(String(vals[0]))) {
      return neg + C.ES_PROCESS_NAME + ":" + esVal(vals[0]);
    }

    const fi = C.fromCanonical(l.field, "es");
    if (!fi.known) ctx.fixme.push(l.field);
    const f = fi.name;
    const WRAP = { contains: ["*", "*"], startswith: ["", "*"], endswith: ["*", ""] };

    switch (l.operator) {
      case "equals": case "wildcard": {
        if (vals.length > 1) return neg + f + ":(" + vals.map(esVal).join(" OR ") + ")";
        return neg + f + ":" + esVal(vals[0]);
      }
      case "contains": case "startswith": case "endswith": {
        const w = WRAP[l.operator];
        const mk = v => w[0] + esTerm(v) + w[1];
        if (vals.length > 1) return neg + f + ":(" + vals.map(mk).join(" OR ") + ")";
        return neg + f + ":" + mk(vals[0]);
      }
      case "regex": {
        const mk = v => "/" + String(v).replace(/\//g, "\\/") + "/";
        if (vals.length > 1) return neg + f + ":(" + vals.map(mk).join(" OR ") + ")";
        return neg + f + ":" + mk(vals[0]);
      }
      case "gt": case "lt": case "gte": case "lte": {
        const sym = { gt: ">", lt: "<", gte: ">=", lte: "<=" }[l.operator];
        return neg + f + ":" + sym + esVal(vals[0]);
      }
      default:
        return neg + f + ":" + esVal(vals[0]);
    }
  }

  const esProfile = {
    joiner: op => op === "OR" ? " OR " : " AND ",
    childParens: () => true,
    negGroup: t => negWrap("NOT", t),
    leaf: esLeaf
  };

  /* ------------------------------------------------------------------ */
  /* 1) Sigma emitter                                                    */
  /* ------------------------------------------------------------------ */

  const SIGMA_MODS = { equals: "", wildcard: "", contains: "|contains",
                       startswith: "|startswith", endswith: "|endswith",
                       regex: "|re", gt: "|gt", lt: "|lt", gte: "|gte", lte: "|lte" };
  const sigmaKey = l => l.field + (SIGMA_MODS[l.operator] || "");

  function yVal(v) {
    if (typeof v === "number") return String(v);
    if (typeof v === "boolean") return v ? "true" : "false";
    const s = String(v);
    if (/^-?\d+$/.test(s.trim())) return s.trim();          /* integers unquoted */
    return "'" + s.replace(/'/g, "''") + "'";
  }

  function defaultTags(category) {
    if (category === "process_creation")   return ["attack.execution"];
    if (category === "network_connection") return ["attack.command-and-control"];
    if (category === "registry_event")     return ["attack.defense-evasion"];
    return ["attack.execution"];
  }

  /* Map the AST onto Sigma detection semantics:
     map fields = AND, value list = OR, list-of-maps = OR,
     condition expression combines the named selections.                 */
  function buildSigmaDetection(ast, notes) {
    const used = new Set();
    const sels = [];                       /* [{name, body}] in emit order */

    function alloc(kind) {
      let name, n;
      if (kind === "main") {
        n = 1;
        for (;;) { name = (n === 1) ? "selection" : "selection_" + n; if (!used.has(name)) break; n++; }
      } else if (kind === "or") {
        n = 1;
        for (;;) { name = "selection_or" + n; if (!used.has(name)) break; n++; }
      } else if (kind === "rootor") {
        n = 1;
        for (;;) { name = "selection_" + n; if (!used.has(name)) break; n++; }
      } else { /* filter */
        if (!used.has("filter_main")) name = "filter_main";
        else { n = 2; for (;;) { name = "filter_" + n; if (!used.has(name)) break; n++; } }
      }
      used.add(name);
      return name;
    }

    const addSel = (name, body) => { sels.push({ name: name, body: body }); };
    const entryOf = l => ({ key: sigmaKey(l), vals: C.asArray(l.value), fixme: l.known === false });

    /* pack non-negated leaves into map selections; AND-of-scalar-contains
       on one field collapses to Field|contains|all; same-key collisions
       overflow into an extra map (selection_2 ...)                       */
    function packMaps(leaves) {
      const rest = [], byField = {};
      for (const l of leaves) {
        if (l.operator === "contains" && !Array.isArray(l.value)) {
          (byField[l.field] = byField[l.field] || []).push(l);
        } else rest.push(l);
      }
      const entries = rest.map(entryOf);
      for (const f in byField) {
        const ls = byField[f];
        if (ls.length > 1) entries.push({ key: f + "|contains|all", vals: ls.map(x => x.value),
                                          fixme: ls.some(x => x.known === false) });
        else entries.push(entryOf(ls[0]));
      }
      const maps = [];
      for (const e of entries) {
        let m = maps.find(mm => !mm.some(x => x.key === e.key));
        if (!m) { m = []; maps.push(m); }
        m.push(e);
      }
      return maps;
    }

    function asSingleMap(node) {
      if (C.isLeaf(node)) return node.negated ? null : [entryOf(node)];
      if (C.isGroup(node) && !node.negated && node.operator === "AND" &&
          node.rules.every(r => C.isLeaf(r) && !r.negated)) {
        const maps = packMaps(node.rules);
        return maps.length === 1 ? maps[0] : null;
      }
      return null;
    }

    /* can this node be ONE selection? (ignoreNeg: caller expresses the
       negation as "and not filter_x")                                   */
    function asSelectionBody(node, ignoreNeg) {
      if (!node) return null;
      if (C.isLeaf(node)) {
        if (node.negated && !ignoreNeg) return null;
        return { type: "map", entries: [entryOf(node)] };
      }
      if (node.negated && !ignoreNeg) return null;
      if (node.operator === "AND") {
        if (!node.rules.every(r => C.isLeaf(r) && !r.negated)) return null;
        const maps = packMaps(node.rules);
        return maps.length === 1 ? { type: "map", entries: maps[0] } : null;
      }
      const alts = node.rules.map(asSingleMap);
      if (alts.some(a => !a)) return null;
      if (alts.length === 1) return { type: "map", entries: alts[0] };
      return { type: "list", maps: alts };
    }

    function handleNode(node) {              /* returns condition sub-expression */
      if (C.isLeaf(node)) {
        if (node.negated) {
          const n = alloc("filter"); addSel(n, { type: "map", entries: [entryOf(node)] });
          return "not " + n;
        }
        const n = alloc("main"); addSel(n, { type: "map", entries: [entryOf(node)] });
        return n;
      }
      if (node.negated) {
        const body = asSelectionBody(node, true);
        if (body) { const n = alloc("filter"); addSel(n, body); return "not " + n; }
        return "not (" + handleNode(C.group(node.operator, node.rules, false)) + ")";
      }
      if (node.operator === "OR") {
        const body = asSelectionBody(node, false);
        if (body) { const n = alloc("or"); addSel(n, body); return n; }
        return "(" + node.rules.map(handleNode).join(" or ") + ")";
      }
      return handleAnd(node);
    }

    function handleAnd(g) {
      const parts = [];
      const plain = g.rules.filter(r => C.isLeaf(r) && !r.negated);
      if (plain.length) {
        packMaps(plain).forEach(entries => {
          const n = alloc("main"); addSel(n, { type: "map", entries: entries }); parts.push(n);
        });
      }
      for (const r of g.rules) {
        if (C.isLeaf(r) && !r.negated) continue;
        if (C.isLeaf(r)) {                   /* negated leaf -> filter */
          const n = alloc("filter"); addSel(n, { type: "map", entries: [entryOf(r)] });
          parts.push("not " + n);
          continue;
        }
        parts.push(handleNode(r));
      }
      return parts.join(" and ");
    }

    let condition;
    if (!ast) {
      addSel("selection", { type: "keyword" });
      condition = "selection";
      notes.push("Empty detection logic; emitted a match-anything selection");
    } else if (C.isGroup(ast) && !ast.negated && ast.operator === "OR") {
      const exprs = [];
      let allSimple = true;
      for (const r of ast.rules) {
        const body = asSelectionBody(r, false);
        if (body) { const n = alloc("rootor"); addSel(n, body); exprs.push(n); }
        else { allSimple = false; exprs.push(handleNode(r)); }
      }
      condition = (allSimple && exprs.length > 2) ? "1 of selection_*" : exprs.join(" or ");
    } else {
      condition = handleNode(ast);
    }

    /* render selections to YAML lines (4-space indent) */
    const IND = "    ";
    const selLines = [];
    function renderMapEntries(entries, ind, out, listCtx) {
      entries.forEach((e, i) => {
        const pre = listCtx ? (i === 0 ? ind + "- " : ind + "  ") : ind;
        const listInd = listCtx ? ind + "  " + IND : ind + IND;
        const fx = e.fixme ? "  " + FIXME : "";
        if (e.vals.length === 1) out.push(pre + e.key + ": " + yVal(e.vals[0]) + fx);
        else {
          out.push(pre + e.key + ":" + fx);
          e.vals.forEach(v => out.push(listInd + "- " + yVal(v)));
        }
      });
    }
    for (const s of sels) {
      selLines.push(IND + s.name + ":");
      if (s.body.type === "keyword") selLines.push(IND + IND + "- '*'");
      else if (s.body.type === "map") renderMapEntries(s.body.entries, IND + IND, selLines, false);
      else s.body.maps.forEach(m => renderMapEntries(m, IND + IND, selLines, true));
    }
    return { selLines: selLines, condition: condition };
  }

  function emitSigma(envelope, metaCtx) {
    envelope = envelope || {};
    const mc = metaCtx || {};
    const meta = envelope.meta || {};
    const notes = (envelope.notes || []).slice();
    const ls = resolveLogsource(envelope, mc);

    const lines = [];
    lines.push("title: " + pick(mc.title, meta.title, "Untitled Detection Rule"));
    lines.push("id: " + pick(meta.id, uuidv4()));
    lines.push("status: " + pick(meta.status, "experimental"));
    lines.push("description: " + pick(mc.description, meta.description, "Auto-translated detection rule."));
    lines.push("author: " + pick(meta.author, "SigmaForge Studio (auto-translated)"));
    lines.push("date: " + pick(meta.date, todayISO()));
    const tags = (Array.isArray(meta.tags) && meta.tags.length) ? meta.tags : defaultTags(ls.category);
    lines.push("tags:");
    tags.forEach(t => lines.push("    - " + t));

    /* full resolved logsource — non-windows products are carried through;
       windows is only defaulted when truly nothing is known               */
    const inferred = !!((envelope.logsource || {}).inferred);
    if (!ls.category && !ls.product && !ls.service) {
      lines.push("logsource:");
      lines.push("    product: windows  # NOTE: logsource unknown - defaulted");
      notes.push("Logsource could not be determined; defaulted to product: windows");
    } else {
      lines.push("logsource:" + (inferred ? "  # logsource inferred from query signals — verify" : ""));
      if (ls.category) lines.push("    category: " + ls.category);
      if (ls.product)  lines.push("    product: " + ls.product);
      if (ls.service)  lines.push("    service: " + ls.service);
    }

    lines.push("detection:");
    const det = buildSigmaDetection(C.normalize(envelope.ast || null), notes);
    det.selLines.forEach(l => lines.push(l));
    lines.push("    condition: " + det.condition);

    const fps = (Array.isArray(meta.falsepositives) && meta.falsepositives.length)
      ? meta.falsepositives : ["Unknown"];
    lines.push("falsepositives:");
    fps.forEach(f => lines.push("    - " + f));
    lines.push("level: " + pick(meta.level, "medium"));

    notes.forEach(n => lines.push("# Translator note: " + n));
    return lines.join("\n") + "\n";
  }

  /* ------------------------------------------------------------------ */
  /* 2) KQL emitter                                                      */
  /* ------------------------------------------------------------------ */

  function emitKQL(envelope, metaCtx) {
    envelope = envelope || {};
    const mc = metaCtx || {};
    const notes = (envelope.notes || []).slice();
    const ls = resolveLogsource(envelope, mc);
    const row = rowFor(ls);
    const ctx = { fixme: [], notes: notes };
    const lines = [];

    if (row) lines.push(row.kqlTable);
    else {
      lines.push("search *");
      notes.push("Unknown logsource; no KQL table mapping - using search *");
    }

    const ast = C.normalize(envelope.ast || null);
    if (ast) {
      let where = "| where " + renderNode(ast, kqlProfile, ctx);
      if (ctx.fixme.length) where += " // " + FIXME + ": " + uniq(ctx.fixme).join(", ");
      lines.push(where);
    } else {
      notes.push("No detection logic to translate");
    }

    if (row && row.kqlTable === "DeviceProcessEvents") {
      lines.push("| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, FolderPath, InitiatingProcessFileName");
    } else if (row && row.kqlTable === "DeviceNetworkEvents") {
      lines.push("| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine");
    }

    /* MDE Device* tables legitimately cover linux/macos — say so explicitly */
    if (row && (ls.product === "linux" || ls.product === "macos")) {
      lines.push("// logsource: " + (row.category || ls.category || "-") + "/" + ls.product +
                 " — MDE Device* tables cover all endpoint OSes");
    }
    if (row && row.note) lines.push("// note: " + row.note);
    const kfb = fallbackNote(ls, row);
    if (kfb) notes.push(kfb);

    notes.forEach(n => lines.push("// Translator note: " + n));
    return lines.join("\n") + "\n";
  }

  /* ------------------------------------------------------------------ */
  /* 3) SPL emitter                                                      */
  /* ------------------------------------------------------------------ */

  function emitSPL(envelope, metaCtx) {
    envelope = envelope || {};
    const mc = metaCtx || {};
    const notes = (envelope.notes || []).slice();
    const ls = resolveLogsource(envelope, mc);
    const row = rowFor(ls);
    const ctx = { fixme: [], notes: notes };

    let head = "index=main";
    if (row) {
      head += ' sourcetype="' + row.splSourcetype + '"';
      if (row.eventCode) head += " EventCode=" + row.eventCode;
      /* surface OS fallback + row caveats as inert `comment()` annotations */
      const fb = fallbackNote(ls, row);
      if (fb) notes.push(fb);
      if (row.note) notes.push(row.note);
    } else {
      notes.push("Unknown logsource; emitted index=main without a sourcetype");
    }

    const ast = C.normalize(envelope.ast || null);
    const expr = ast ? renderNode(ast, splProfile, ctx) : "";
    let line1 = head + (expr ? " " + expr : "");
    /* SPL classic search has no comment syntax; use the conventional
       inert `comment(...)` macro for FIXME flags and translator notes  */
    if (ctx.fixme.length) {
      line1 += ' `comment("' + FIXME + ": " + uniq(ctx.fixme).join(", ") + '")`';
    }
    notes.forEach(n => { line1 += ' `comment("Translator note: ' + String(n).replace(/"/g, "'") + '")`'; });

    let stats = "| stats count min(_time) as firstTime max(_time) as lastTime";
    if (row && row.category === "process_creation") stats += " by Computer, User, Image, CommandLine";
    else if (row && row.category === "network_connection") stats += " by Computer, Image, DestinationIp, DestinationPort";

    return line1 + "\n" + stats + "\n";
  }

  /* ------------------------------------------------------------------ */
  /* 4) Elastalert2 emitter                                              */
  /* ------------------------------------------------------------------ */

  function emitElastalert(envelope, metaCtx) {
    envelope = envelope || {};
    const mc = metaCtx || {};
    const meta = envelope.meta || {};
    const notes = (envelope.notes || []).slice();
    const ls = resolveLogsource(envelope, mc);
    const row = rowFor(ls);
    const ctx = { fixme: [], notes: notes };

    const ast = C.normalize(envelope.ast || null);
    const astStr = ast ? renderNode(ast, esProfile, ctx) : "";
    const prefix = esPrefix(row);
    let q;
    if (prefix && astStr) q = prefix + " AND " + (C.isGroup(ast) ? "(" + astStr + ")" : astStr);
    else q = astStr || prefix || "*";
    if (!row) notes.push("Unknown logsource; no event.category/event.type prefix added");
    if (!ast) notes.push("No detection logic to translate");
    const fb = fallbackNote(ls, row);
    if (fb) notes.push(fb);

    const lines = [];
    lines.push("name: " + pick(mc.title, meta.title, "Untitled Detection Rule"));
    if (row) {
      lines.push("# logsource: " + (row.category || ls.category || "-") + "/" + (row.product || ls.product || "-"));
      if (row.note) lines.push("# note: " + row.note);
    }
    lines.push("type: any");
    lines.push("index: " + ((row && row.esIndex) || "winlogbeat-*"));
    lines.push("description: " + pick(mc.description, meta.description, "Auto-translated detection rule."));
    lines.push("filter:");
    lines.push("  - query:");
    lines.push("      query_string:");
    let qline = "        query: '" + q.replace(/'/g, "''") + "'";
    if (ctx.fixme.length) qline += "  " + FIXME + ": " + uniq(ctx.fixme).join(", ");
    lines.push(qline);
    lines.push("alert:");
    lines.push("  - debug");
    lines.push("realert:");
    lines.push("  minutes: 5");

    notes.forEach(n => lines.push("# Translator note: " + n));
    return lines.join("\n") + "\n";
  }

  /* ------------------------------------------------------------------ */
  /* 5) Raw Lucene emitter                                               */
  /* ------------------------------------------------------------------ */

  /* Emits ONLY the raw Lucene query string (what emitElastalert puts in
     the query_string body), including the event.category/event.type
     prefix when the resolved row provides them.
     Lucene query_string syntax has NO comment construct, so nothing is
     appended to the query itself: FIXME flags and translator notes are
     emitted on separate lines BELOW the query, each prefixed with "#".
     Callers display the output as-is.                                    */
  function emitLucene(envelope, metaCtx) {
    envelope = envelope || {};
    const mc = metaCtx || {};
    const notes = (envelope.notes || []).slice();
    const ls = resolveLogsource(envelope, mc);
    const row = rowFor(ls);
    const ctx = { fixme: [], notes: notes };

    const ast = C.normalize(envelope.ast || null);
    const astStr = ast ? renderNode(ast, esProfile, ctx) : "";
    const prefix = esPrefix(row);
    let q;
    if (prefix && astStr) q = prefix + " AND " + (C.isGroup(ast) ? "(" + astStr + ")" : astStr);
    else q = astStr || prefix || "*";
    if (!row) notes.push("Unknown logsource; no event.category/event.type prefix added");
    if (!ast) notes.push("No detection logic to translate");
    const fb = fallbackNote(ls, row);
    if (fb) notes.push(fb);
    if (row && row.note) notes.push(row.note);

    const lines = [q];
    if (ctx.fixme.length) lines.push(FIXME + ": " + uniq(ctx.fixme).join(", "));
    notes.forEach(n => lines.push("# Translator note: " + n));
    return lines.join("\n") + "\n";
  }

  return { emitSigma, emitKQL, emitSPL, emitElastalert, emitLucene };
})();
