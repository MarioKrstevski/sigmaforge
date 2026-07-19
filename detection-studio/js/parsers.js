"use strict";
/* =============================================================================
   DSParsers — KQL / SPL / Sigma / Elastalert2  →  canonical AST envelopes.

   Loads via <script> AFTER core.js; codes strictly against the DSCore
   contract (AST nodes, parse envelope, field dictionary, logsource map).

   Machinery (shared across all four languages — no regex search/replace
   translation):
     - tokenize(text, opts): identifiers/words, numbers, quoted strings with
       escapes (incl. KQL @"verbatim"), symbols, line comments.
     - precedence-climbing boolean expression parser: NOT > AND > OR,
       arbitrary parenthesis nesting, parameterized per language (keyword
       case rules, implicit-AND, leaf parser).
     - hand-rolled indentation-tracking YAML-subset reader for Sigma and
       Elastalert2 (maps, sequences, nested blocks, block scalars, inline
       [] / {} collections, quoted scalars, comments).
   ============================================================================= */
window.DSParsers = (function () {

  const C = window.DSCore;

  /* =========================================================================
     SHARED TOKENIZER
     token := { type: "word"|"num"|"str"|"sym", value }
     ========================================================================= */
  function tokenize(text, opts, notes) {
    const symbols = (opts.symbols || []).slice().sort((a, b) => b.length - a.length);
    const toks = [];
    let i = 0;
    const n = text.length;

    function symAt(p) {
      for (let s = 0; s < symbols.length; s++)
        if (text.startsWith(symbols[s], p)) return symbols[s];
      return null;
    }

    while (i < n) {
      const ch = text[i];
      if (/\s/.test(ch)) { i++; continue; }
      if (opts.lineComment && text.startsWith(opts.lineComment, i)) {
        while (i < n && text[i] !== "\n") i++;
        continue;
      }
      /* KQL @"verbatim string" — no backslash escapes, "" escapes a quote */
      if (opts.verbatim && ch === "@" && text[i + 1] === '"') {
        i += 2;
        let v = "";
        while (i < n) {
          if (text[i] === '"') {
            if (text[i + 1] === '"') { v += '"'; i += 2; continue; }
            i++; break;
          }
          v += text[i++];
        }
        toks.push({ type: "str", value: v });
        continue;
      }
      if (ch === '"' || (opts.singleQuote && ch === "'")) {
        const q = ch;
        i++;
        let v = "", closed = false;
        while (i < n) {
          const c = text[i];
          if (c === "\\" && i + 1 < n) {
            const e = text[i + 1];
            v += e === "n" ? "\n" : e === "t" ? "\t" : e === "r" ? "\r" : e;
            i += 2;
            continue;
          }
          if (c === q) { i++; closed = true; break; }
          v += c; i++;
        }
        if (!closed && notes) notes.push("Tokenizer: unterminated quoted string — accepted to end of input.");
        toks.push({ type: "str", value: v });
        continue;
      }
      const s = symAt(i);
      if (s) { toks.push({ type: "sym", value: s }); i += s.length; continue; }
      /* word: run until whitespace, quote, comment start or a symbol start */
      let w = "";
      while (i < n) {
        const c = text[i];
        if (/\s/.test(c) || c === '"' || (opts.singleQuote && c === "'") ||
            symAt(i) || (opts.lineComment && text.startsWith(opts.lineComment, i))) break;
        w += c; i++;
      }
      if (!w) { i++; continue; } /* safety: never stall */
      if (/^-?\d+$/.test(w)) toks.push({ type: "num", value: parseInt(w, 10) });
      else if (/^-?\d+\.\d+$/.test(w)) toks.push({ type: "num", value: parseFloat(w) });
      else toks.push({ type: "word", value: w });
    }
    return toks;
  }

  function TS(toks) { this.t = toks; this.i = 0; }
  TS.prototype.peek = function (k) { return this.t[this.i + (k || 0)] || null; };
  TS.prototype.next = function () { return this.t[this.i++] || null; };
  TS.prototype.eof  = function () { return this.i >= this.t.length; };

  const isWord   = (t, v) => !!t && t.type === "word" && t.value === v;
  const isWordCI = (t, v) => !!t && t.type === "word" && t.value.toLowerCase() === v;
  const isSym    = (t, v) => !!t && t.type === "sym" && t.value === v;

  function splitTokens(toks, symVal) {
    const segs = [[]];
    for (const t of toks) {
      if (t.type === "sym" && t.value === symVal) segs.push([]);
      else segs[segs.length - 1].push(t);
    }
    return segs;
  }

  /* =========================================================================
     SHARED EXPRESSION PARSER (precedence climbing: NOT > AND > OR)
     cfg := { isOr(t), isAnd(t), isNot(t), implicitAnd: bool,
              leaf(ts) -> Node|null, notes: [], label: string,
              implicitNote?: string }
     Dropped/unmappable leaves return null; null operands vanish from joins.
     ========================================================================= */
  function negateNode(n) {
    if (!n) return null;
    n.negated = !n.negated;
    return n;
  }
  function joinNodes(op, a, b) {
    if (!a) return b;
    if (!b) return a;
    return C.group(op, [a, b], false);
  }

  function parseOrLvl(ts, cfg) {
    let n = parseAndLvl(ts, cfg);
    while (cfg.isOr(ts.peek())) {
      ts.next();
      n = joinNodes("OR", n, parseAndLvl(ts, cfg));
    }
    return n;
  }
  function parseAndLvl(ts, cfg) {
    let n = parseUnary(ts, cfg);
    for (;;) {
      const t = ts.peek();
      if (cfg.isAnd(t)) {
        ts.next();
        n = joinNodes("AND", n, parseUnary(ts, cfg));
      } else if (cfg.implicitAnd && t && !cfg.isOr(t) && !isSym(t, ")")) {
        if (cfg.implicitNote && !cfg._implicitNoted) {
          cfg._implicitNoted = true;
          cfg.notes.push(cfg.implicitNote);
        }
        n = joinNodes("AND", n, parseUnary(ts, cfg));
      } else break;
    }
    return n;
  }
  function parseUnary(ts, cfg) {
    if (cfg.isNot(ts.peek())) {
      ts.next();
      return negateNode(parseUnary(ts, cfg));
    }
    return parsePrimary(ts, cfg);
  }
  function parsePrimary(ts, cfg) {
    const t = ts.peek();
    if (isSym(t, "(")) {
      ts.next();
      const n = parseOrLvl(ts, cfg);
      if (isSym(ts.peek(), ")")) ts.next();
      else cfg.notes.push(cfg.label + ": missing closing parenthesis.");
      return n;
    }
    if (isSym(t, ")")) return null; /* empty group / stray — caller handles */
    return cfg.leaf(ts);
  }
  /* Drive a whole token stream through the expression parser; anything the
     grammar cannot place is consumed as a stray token (never an infinite loop). */
  function parseFull(ts, cfg) {
    let n = null;
    while (!ts.eof()) {
      const before = ts.i;
      const part = parseOrLvl(ts, cfg);
      n = joinNodes("AND", n, part);
      if (ts.i === before) {
        const stray = ts.next();
        cfg.notes.push(cfg.label + ": stray token '" + String(stray && stray.value) + "' ignored.");
      }
    }
    return n;
  }

  /* Read "( v1, v2, ... )" — returns array of raw values, or null. */
  function readParenList(ts, notes, label) {
    if (!isSym(ts.peek(), "(")) {
      notes.push(label + ": expected '(' to open a value list.");
      return null;
    }
    ts.next();
    const vals = [];
    while (!ts.eof()) {
      const t = ts.next();
      if (isSym(t, ")")) return vals;
      if (isSym(t, ",")) continue;
      if (t.type === "str" || t.type === "num" || t.type === "word") vals.push(t.value);
      else notes.push(label + ": unexpected token '" + t.value + "' in value list.");
    }
    notes.push(label + ": unterminated value list.");
    return vals;
  }

  /* Wildcard classification shared by SPL and Lucene.
     Returns null for bare "*" (existence), else { op, value }. */
  function wildcardOp(v) {
    if (v === "*") return null;
    const lead = v.startsWith("*"), trail = v.endsWith("*") && v.length > 1;
    let inner = v;
    if (lead) inner = inner.slice(1);
    if (trail) inner = inner.slice(0, -1);
    if (inner.indexOf("*") !== -1) return { op: "wildcard", value: v };
    if (lead && trail) return { op: "contains", value: inner };
    if (lead) return { op: "endswith", value: inner };
    if (trail) return { op: "startswith", value: inner };
    return { op: "equals", value: v };
  }

  function dedupe(arr) {
    const seen = {};
    return arr.filter(x => (seen[x] ? false : (seen[x] = true)));
  }
  function envelope(ast, logsource, meta, notes) {
    return {
      ast: ast ? C.normalize(ast) : null,
      logsource: logsource || {},
      meta: meta || {},
      notes: dedupe(notes || [])
    };
  }
  const cloneNode = n => (n == null ? null : JSON.parse(JSON.stringify(n)));

  /* Fill missing logsource parts via DSCore.inferLogsource (field-usage +
     value-shape heuristics). Only used by languages whose queries carry no
     declared logsource (KQL/SPL/Lucene/Elastalert) — Sigma declares its own. */
  function inferInto(env, ast, label) {
    const ls = env.logsource || {};
    if ((ls.category && ls.product) || !ast) return;
    const inf = C.inferLogsource(ast, { category: ls.category || null, product: ls.product || null });
    if (!inf.category && !inf.product) return;
    if (!ls.category && inf.category) ls.category = inf.category;
    if (!ls.product && inf.product) ls.product = inf.product;
    ls.inferred = true;
    ls.reasons = inf.reasons;
    env.logsource = ls;
    env.notes.push(label + ": logsource inferred: " + (ls.category || "?") + "/" + (ls.product || "?") +
      " (" + inf.confidence + " confidence" +
      (inf.reasons.length ? "; signals: " + inf.reasons.slice(0, 3).join("; ") : "") + ") — override in the Metadata Context Panel if wrong.");
  }

  /* =========================================================================
     1) KQL  (Microsoft Sentinel / Defender advanced hunting)
     ========================================================================= */
  const KQL_OPTS = { symbols: ["==", "=~", "!=", "(", ")", ",", "|"], lineComment: "//", verbatim: true, singleQuote: true };

  function parseKQL(text) {
    if (!text || !text.trim()) throw new Error("Empty KQL query — nothing to parse.");
    const notes = [];
    const toks = tokenize(text, KQL_OPTS, notes);
    if (!toks.length) throw new Error("KQL query contains no parseable tokens.");
    const segs = splitTokens(toks, "|");

    /* first pipe segment: table name */
    let logsource = {};
    let table = null;
    const head = segs[0].filter(t => t.type === "word");
    if (head.length) {
      let hi = 0;
      if (head[0].value.toLowerCase() === "union") {
        notes.push("KQL: detection-relevant operator 'union' dropped — only the first table is used.");
        hi = 1;
      }
      if (head[hi]) table = head[hi].value;
    }
    if (table) {
      const row = C.findLogsource({ kqlTable: table });
      if (row) {
        logsource = {};
        if (row.category) logsource.category = row.category;
        if (row.service) logsource.service = row.service;
        /* MDE Device* tables cover windows, linux AND macos — leave the
           product open and let value-shape inference decide below. */
        if (!/^Device/i.test(table)) logsource.product = row.product;
      } else {
        notes.push("KQL: table '" + table + "' not in the logsource map — logsource unknown.");
      }
    } else {
      notes.push("KQL: no table name found — logsource unknown.");
    }

    const cfg = {
      isOr: t => isWord(t, "or"),
      isAnd: t => isWord(t, "and"),
      isNot: t => isWord(t, "not"),
      implicitAnd: false,
      notes: notes,
      label: "KQL",
      leaf: ts => kqlLeaf(ts, notes)
    };

    const parts = [];
    for (let s = 1; s < segs.length; s++) {
      const seg = segs[s];
      if (!seg.length) continue;
      const stage = seg[0].type === "word" ? seg[0].value.toLowerCase() : "";
      if (stage === "where") {
        const node = parseFull(new TS(seg.slice(1)), cfg);
        if (node) parts.push(node);
      } else if (stage === "summarize" || stage === "join" || stage === "union") {
        notes.push("KQL: detection-relevant operator '" + stage + "' dropped — review manually.");
      }
      /* project / extend / order / sort / top / take / limit / distinct /
         count / render / parse ... — presentation only, ignored silently */
    }
    const ast = parts.reduce((a, b) => joinNodes("AND", a, b), null);
    const env = { notes: notes, logsource: logsource };
    inferInto(env, ast, "KQL");
    return envelope(ast, env.logsource, {}, notes);
  }

  function kqlLeaf(ts, notes) {
    const t = ts.next();
    if (!t) return null;
    if (t.type !== "word") {
      notes.push("KQL: unexpected token '" + t.value + "' skipped.");
      return null;
    }
    const fieldRaw = t.value;
    const op = ts.peek();

    if (isSym(op, "==") || isSym(op, "=~") || isSym(op, "!=")) {
      ts.next();
      const v = kqlValue(ts, notes);
      if (v === undefined) return null;
      return kqlMakeLeaf(fieldRaw, "equals", v, op.value === "!=", notes);
    }

    if (op && op.type === "word") {
      const w = op.value;
      const bang = w.charAt(0) === "!";
      const base = (bang ? w.slice(1) : w).toLowerCase();
      const SIMPLE = {
        has: "contains", contains: "contains", hasprefix: "startswith",
        startswith: "startswith", hassuffix: "endswith", endswith: "endswith"
      };
      if (SIMPLE[base]) {
        ts.next();
        const v = kqlValue(ts, notes);
        if (v === undefined) return null;
        return kqlMakeLeaf(fieldRaw, SIMPLE[base], v, bang, notes);
      }
      if (base === "in" || base === "in~") {
        ts.next();
        const list = readParenList(ts, notes, "KQL");
        if (!list || !list.length) return null;
        return kqlMakeLeaf(fieldRaw, "equals", list, bang, notes);
      }
      if (base === "has_any") {
        ts.next();
        const list = readParenList(ts, notes, "KQL");
        if (!list || !list.length) return null;
        return kqlMakeLeaf(fieldRaw, "contains", list, bang, notes);
      }
      if (base === "has_all") {
        ts.next();
        const list = readParenList(ts, notes, "KQL");
        if (!list || !list.length) return null;
        notes.push("KQL: has_all translated to an AND-group of contains leaves (ALL semantics preserved).");
        const leaves = list.map(v => kqlMakeLeaf(fieldRaw, "contains", v, false, notes));
        return leaves.length === 1 ? negateNodeIf(leaves[0], bang) : C.group("AND", leaves, bang);
      }
      if (base === "matches") {
        ts.next();
        if (isWord(ts.peek(), "regex")) ts.next();
        const v = kqlValue(ts, notes);
        if (v === undefined) return null;
        return kqlMakeLeaf(fieldRaw, "regex", v, bang, notes);
      }
      notes.push("KQL: unsupported operator '" + w + "' after '" + fieldRaw + "' — condition dropped.");
      ts.next();
      const p = ts.peek();
      if (p && (p.type === "str" || p.type === "num")) ts.next();
      else if (isSym(p, "(")) readParenList(ts, notes, "KQL");
      return null;
    }

    notes.push("KQL: dangling identifier '" + fieldRaw + "' dropped.");
    return null;
  }
  function negateNodeIf(n, yes) { return yes ? negateNode(n) : n; }

  function kqlValue(ts, notes) {
    const t = ts.peek();
    if (!t) { notes.push("KQL: missing comparison value."); return undefined; }
    if (t.type === "str" || t.type === "num") { ts.next(); return t.value; }
    if (isSym(t, "(")) {
      const list = readParenList(ts, notes, "KQL");
      return list && list.length ? (list.length === 1 ? list[0] : list) : undefined;
    }
    if (t.type === "word") {
      ts.next();
      if (isSym(ts.peek(), "(")) { /* function value, e.g. ago(7d) — skip balanced */
        let depth = 0;
        do {
          const x = ts.next();
          if (isSym(x, "(")) depth++;
          else if (isSym(x, ")")) depth--;
        } while (depth > 0 && !ts.eof());
        notes.push("KQL: function value '" + t.value + "(...)' not translatable — condition dropped.");
        return undefined;
      }
      return t.value; /* bare identifier value, e.g. true/false */
    }
    notes.push("KQL: unexpected value token '" + t.value + "'.");
    return undefined;
  }

  function kqlMakeLeaf(fieldRaw, cmp, value, neg, notes) {
    const lower = fieldRaw.toLowerCase();
    /* FileName (bare process name) ≈ Sigma Image|endswith */
    if (lower === C.KQL_FILENAME.toLowerCase()) {
      notes.push("KQL: FileName (bare process name) mapped to Image endswith.");
      const op2 = cmp === "equals" ? "endswith" : cmp;
      return C.leaf("Image", op2, value, neg, true);
    }
    /* ActionType ConnectionSuccess/ConnectionRequest ≈ Sysmon Initiated=true */
    if (lower === "actiontype" && cmp === "equals") {
      const vals = C.asArray(value).map(String);
      if (vals.length && vals.every(v => v === "ConnectionSuccess" || v === "ConnectionRequest")) {
        notes.push("KQL: ActionType " + vals.join("/") + " mapped to Sysmon Initiated=true (outbound connection).");
        return C.leaf(C.F_INITIATED, "equals", "true", neg, true);
      }
    }
    const m = C.toCanonical(fieldRaw, "kql");
    return C.leaf(m.name, cmp, value, neg, m.known);
  }

  /* =========================================================================
     2) SPL  (Splunk)
     ========================================================================= */
  const SPL_OPTS = { symbols: ["!=", "==", "=", "(", ")", ",", "|"], lineComment: null, verbatim: false, singleQuote: false };

  function parseSPL(text) {
    if (!text || !text.trim()) throw new Error("Empty SPL search — nothing to parse.");
    const notes = [];
    let src = text;
    if (src.indexOf("`") !== -1) {
      src = src.replace(/`[^`]*`/g, " ");
      notes.push("SPL: macro reference(s) `...` stripped — expand macros manually.");
      if (!src.trim()) throw new Error("SPL search contained only macro references.");
    }
    const toks = tokenize(src, SPL_OPTS, notes);
    if (!toks.length) throw new Error("SPL search contains no parseable tokens.");
    const segs = splitTokens(toks, "|");
    const env = { notes: notes, logsource: {} };

    const cfg = {
      isOr: t => isWord(t, "OR"),
      isAnd: t => isWord(t, "AND"),
      isNot: t => isWord(t, "NOT"),
      implicitAnd: true,
      notes: notes,
      label: "SPL",
      leaf: ts => splLeaf(ts, env)
    };

    let head = segs[0];
    if (head.length && isWordCI(head[0], "search")) head = head.slice(1);
    const parts = [];
    const first = parseFull(new TS(head), cfg);
    if (first) parts.push(first);

    for (let s = 1; s < segs.length; s++) {
      const seg = segs[s];
      if (!seg.length) continue;
      const stage = seg[0].type === "word" ? seg[0].value.toLowerCase() : "";
      if (stage === "where" || stage === "search") {
        const node = parseFull(new TS(seg.slice(1)), cfg);
        if (node) parts.push(node);
      } else if (stage === "eval") {
        notes.push("SPL: eval stage dropped — it may carry detection logic; review manually.");
      } else if (stage === "regex") {
        notes.push("SPL: regex stage dropped — it filters events; review manually.");
      }
      /* stats / table / fields / sort / dedup / convert / rename / head /
         chart / timechart ... — presentation/aggregation, ignored */
    }
    const ast = parts.reduce((a, b) => joinNodes("AND", a, b), null);
    /* resolve logsource from the collected hints (order-independent) */
    if (env.eventCodeHint) {
      const row = C.findLogsource({ eventCode: env.eventCodeHint, product: env.productHint, sourcetype: env.sourcetypeHint });
      if (row) env.logsource = { category: row.category, product: env.productHint || row.product };
      else notes.push("SPL: unrecognized EventCode=" + env.eventCodeHint + " — logsource unknown.");
    } else if (env.sourcetypeHint) {
      const row = C.findLogsource({ sourcetype: env.sourcetypeHint, product: env.productHint });
      if (row && row.category) env.logsource = { category: row.category, product: env.productHint || row.product };
      else if (row && row.service) env.logsource = { service: row.service, product: env.productHint || row.product };
      else if (env.productHint) env.logsource.product = env.productHint;
    } else if (env.productHint) {
      env.logsource.product = env.productHint;
    }
    inferInto(env, ast, "SPL");
    return envelope(ast, env.logsource, {}, notes);
  }

  function splLeaf(ts, env) {
    const notes = env.notes;
    const t = ts.next();
    if (!t) return null;
    if (t.type === "str") return splBareTerm(t.value, env, true);
    if (t.type === "num") return splBareTerm(String(t.value), env, false);
    if (t.type === "sym") {
      notes.push("SPL: stray '" + t.value + "' ignored.");
      return null;
    }
    /* word */
    const nx = ts.peek();
    if (isSym(nx, "=") || isSym(nx, "!=") || isSym(nx, "==")) {
      ts.next();
      const vt = ts.peek();
      if (!vt || (vt.type === "sym" && vt.value !== "(")) {
        notes.push("SPL: missing value for '" + t.value + "' — term dropped.");
        return null;
      }
      if (isSym(vt, "(")) {
        readParenList(ts, notes, "SPL");
        notes.push("SPL: parenthesized value after '" + t.value + "=' not supported — term dropped.");
        return null;
      }
      ts.next();
      return splField(t.value, vt.value, nx.value === "!=", env);
    }
    if (nx && nx.type === "word" && nx.value.toUpperCase() === "IN" && isSym(ts.peek(1), "(")) {
      ts.next(); /* IN */
      const list = readParenList(ts, notes, "SPL");
      if (!list || !list.length) return null;
      return splFieldIn(t.value, list, env);
    }
    return splBareTerm(t.value, env, false);
  }

  function splBareTerm(v, env, quoted) {
    const up = v.toUpperCase();
    if (!quoted && (up === "OR" || up === "AND" || up === "NOT") && v !== up) {
      env.notes.push("SPL: lowercase '" + v + "' treated as literal — SPL operators must be uppercase.");
    } else {
      env.notes.push("SPL: bare term " + (quoted ? '"' + v + '"' : "'" + v + "'") +
                     " treated as raw text search (CommandLine contains).");
    }
    return C.leaf("CommandLine", "contains", v, false, true);
  }

  function splField(fieldRaw, val, neg, env) {
    const lower = fieldRaw.toLowerCase();
    /* meta terms → envelope, not AST */
    if (lower === "index" || lower === "source" || lower === "host") {
      env.notes.push("SPL: meta term " + fieldRaw + "=" + val + " consumed (scoping only, not detection logic).");
      return null;
    }
    if (lower === "sourcetype") {
      env.notes.push("SPL: meta term sourcetype=" + val + " consumed (scoping only, not detection logic).");
      const sv = String(val);
      env.sourcetypeHint = sv;
      /* sourcetype family → OS product hint (EventCode picks the category) */
      if (/linux-sysmon/i.test(sv)) env.productHint = "linux";
      else if (/osquery/i.test(sv)) env.productHint = "macos";
      else if (/^(xml)?wineventlog/i.test(sv)) env.productHint = "windows";
      return null;
    }
    if (lower === "eventcode") {
      env.eventCodeHint = String(val);
      return null;
    }
    const m = C.toCanonical(fieldRaw, "spl");
    if (typeof val === "number") return C.leaf(m.name, "equals", val, neg, m.known);
    const w = wildcardOp(String(val));
    if (!w) {
      env.notes.push("SPL: existence check " + fieldRaw + "=* dropped (no portable equivalent).");
      return null;
    }
    return C.leaf(m.name, w.op, w.value, neg, m.known);
  }

  function splFieldIn(fieldRaw, values, env) {
    const m = C.toCanonical(fieldRaw, "spl");
    const hasWild = values.some(v => typeof v === "string" && v.indexOf("*") !== -1);
    if (!hasWild) {
      const vals = values.map(v => v);
      return C.leaf(m.name, "equals", vals, false, m.known);
    }
    env.notes.push("SPL: wildcard values in " + fieldRaw + " IN (...) translated to contains (stars stripped).");
    const vals = values.map(v => String(v).replace(/\*/g, ""));
    return C.leaf(m.name, "contains", vals, false, m.known);
  }

  /* =========================================================================
     YAML-SUBSET READER (shared by Sigma + Elastalert2)
     Supports: mappings, sequences (same-indent or nested), nested blocks,
     "- key: value" map items, quoted scalars ('' and \" escapes), integers,
     inline [a, b] and {k: v}, block scalars | and >, comments, --- markers.
     ========================================================================= */
  function yamlStripComment(line) {
    let q = null;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (q === "'") {
        if (c === "'") {
          if (line[i + 1] === "'") i++;
          else q = null;
        }
      } else if (q === '"') {
        if (c === "\\") i++;
        else if (c === '"') q = null;
      } else {
        if (c === "'" || c === '"') q = c;
        else if (c === "#" && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i);
      }
    }
    return line;
  }

  function yamlLines(text) {
    const out = [];
    text.split(/\r?\n/).forEach(raw => {
      let line = raw.replace(/\t/g, "  ");
      line = yamlStripComment(line);
      if (!line.trim()) return;
      if (/^\s*(---|\.\.\.)\s*$/.test(line)) return;
      const indent = line.match(/^ */)[0].length;
      out.push({ indent: indent, text: line.trim(), raw: line });
    });
    return out;
  }

  const yamlIsDash = t => /^-(\s|$)/.test(t);

  function yamlKeyMatch(text) {
    if (text[0] === "'" || text[0] === '"') return null;
    const m = text.match(/^([^:]+):(?:\s+(.*))?$/);
    if (!m) return null;
    return { key: m[1].trim(), val: m[2] !== undefined ? m[2].trim() : null };
  }

  function yamlSplitTopCommas(s) {
    const parts = [];
    let cur = "", q = null, depth = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (q) {
        cur += c;
        if (q === "'" && c === "'") { if (s[i + 1] === "'") { cur += s[++i]; } else q = null; }
        else if (q === '"') { if (c === "\\") { cur += s[++i] || ""; } else if (c === '"') q = null; }
      } else if (c === "'" || c === '"') { q = c; cur += c; }
      else if (c === "[" || c === "{") { depth++; cur += c; }
      else if (c === "]" || c === "}") { depth--; cur += c; }
      else if (c === "," && depth === 0) { parts.push(cur.trim()); cur = ""; }
      else cur += c;
    }
    if (cur.trim()) parts.push(cur.trim());
    return parts;
  }

  function yamlScalar(s) {
    s = String(s).trim();
    if (/^\[[\s\S]*\]$/.test(s)) {
      const inner = s.slice(1, -1).trim();
      return inner ? yamlSplitTopCommas(inner).map(yamlScalar) : [];
    }
    if (/^\{[\s\S]*\}$/.test(s)) {
      const o = {};
      yamlSplitTopCommas(s.slice(1, -1)).forEach(p => {
        const i = p.indexOf(":");
        if (i > 0) o[yamlScalar(p.slice(0, i))] = yamlScalar(p.slice(i + 1));
      });
      return o;
    }
    if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'")
      return s.slice(1, -1).replace(/''/g, "'");
    if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"')
      return s.slice(1, -1).replace(/\\(.)/g, (_, c) => c === "n" ? "\n" : c === "t" ? "\t" : c === "r" ? "\r" : c);
    if (/^-?\d+$/.test(s)) return parseInt(s, 10);
    if (/^-?\d+\.\d+$/.test(s)) return parseFloat(s);
    return s;
  }

  function yamlParse(text, notes) {
    const lines = yamlLines(text);
    if (!lines.length) return null;
    return yamlBlock(lines, 0, lines[0].indent, notes).value;
  }

  function yamlBlock(lines, pos, indent, notes) {
    if (pos >= lines.length || lines[pos].indent < indent) return { value: null, pos: pos };
    if (yamlIsDash(lines[pos].text)) return yamlSeq(lines, pos, lines[pos].indent, notes);
    return yamlMap(lines, pos, lines[pos].indent, notes, null);
  }

  function yamlSeq(lines, pos, indent, notes) {
    const arr = [];
    while (pos < lines.length) {
      const ln = lines[pos];
      if (ln.indent !== indent || !yamlIsDash(ln.text)) break;
      const rest = ln.text.replace(/^-\s*/, "");
      if (!rest) {
        const nxt = lines[pos + 1];
        if (nxt && nxt.indent > indent) {
          const r = yamlBlock(lines, pos + 1, nxt.indent, notes);
          arr.push(r.value);
          pos = r.pos;
        } else { arr.push(null); pos++; }
        continue;
      }
      const km = yamlKeyMatch(rest);
      if (km) {
        const keyCol = ln.indent + (ln.text.length - rest.length);
        const r = yamlMap(lines, pos + 1, keyCol, notes, km);
        arr.push(r.value);
        pos = r.pos;
      } else {
        arr.push(yamlScalar(rest));
        pos++;
      }
    }
    return { value: arr, pos: pos };
  }

  function yamlMap(lines, pos, indent, notes, first) {
    const obj = {};
    if (first) pos = yamlMapEntry(lines, pos, indent, notes, obj, first.key, first.val);
    while (pos < lines.length) {
      const ln = lines[pos];
      if (ln.indent < indent) break;
      if (ln.indent > indent) {
        if (notes) notes.push("YAML: unexpected indentation at '" + ln.text + "' — line skipped.");
        pos++;
        continue;
      }
      if (yamlIsDash(ln.text)) break; /* sequence at same indent belongs to caller's key */
      const km = yamlKeyMatch(ln.text);
      if (!km) {
        if (notes) notes.push("YAML: unparsed line skipped: '" + ln.text + "'.");
        pos++;
        continue;
      }
      pos = yamlMapEntry(lines, pos + 1, indent, notes, obj, km.key, km.val);
    }
    return { value: obj, pos: pos };
  }

  /* pos points at the line AFTER the key line; returns next position. */
  function yamlMapEntry(lines, pos, indent, notes, obj, key, val) {
    if (val !== null && val !== "") {
      if (/^[|>][+-]?$/.test(val)) { /* block scalar */
        const buf = [];
        let minIndent = Infinity;
        while (pos < lines.length && lines[pos].indent > indent) {
          minIndent = Math.min(minIndent, lines[pos].indent);
          buf.push(lines[pos]);
          pos++;
        }
        obj[key] = buf.map(l => l.raw.slice(minIndent)).join(val[0] === "|" ? "\n" : " ");
        return pos;
      }
      obj[key] = yamlScalar(val);
      return pos;
    }
    const nxt = lines[pos];
    if (nxt && nxt.indent > indent) {
      const r = yamlBlock(lines, pos, nxt.indent, notes);
      obj[key] = r.value;
      return r.pos;
    }
    if (nxt && nxt.indent === indent && yamlIsDash(nxt.text)) {
      const r = yamlSeq(lines, pos, indent, notes);
      obj[key] = r.value;
      return r.pos;
    }
    obj[key] = null;
    return pos;
  }

  /* =========================================================================
     3) SIGMA
     ========================================================================= */
  function parseSigma(text) {
    if (!text || !text.trim()) throw new Error("Empty Sigma rule — nothing to parse.");
    const notes = [];
    const doc = yamlParse(text, notes);
    if (!doc || typeof doc !== "object" || Array.isArray(doc))
      throw new Error("Sigma rule is not a YAML mapping — cannot parse.");

    const meta = {};
    ["title", "id", "status", "description", "author", "date", "level"].forEach(k => {
      if (doc[k] !== null && doc[k] !== undefined) meta[k] = String(doc[k]);
    });
    ["tags", "falsepositives", "references"].forEach(k => {
      if (Array.isArray(doc[k])) meta[k] = doc[k].filter(v => v != null).map(String);
    });

    let logsource = {};
    if (doc.logsource && typeof doc.logsource === "object" && !Array.isArray(doc.logsource)) {
      ["product", "service", "category"].forEach(k => {
        if (doc.logsource[k] != null) logsource[k] = String(doc.logsource[k]);
      });
      if (doc.logsource.definition != null)
        notes.push("Sigma: logsource definition: " + doc.logsource.definition);
    }

    const det = doc.detection;
    if (!det || typeof det !== "object" || Array.isArray(det))
      throw new Error("Sigma rule has no usable detection section.");

    const selections = {};
    let condition = null;
    Object.keys(det).forEach(k => {
      if (k === "condition") condition = det[k];
      else if (k === "timeframe")
        notes.push("Sigma: timeframe '" + det[k] + "' dropped (aggregation not supported).");
      else selections[k] = sigmaSelection(k, det[k], notes);
    });

    let ast = null;
    if (condition === null || condition === undefined) {
      notes.push("Sigma: no condition line — combining all selections with AND.");
      ast = Object.keys(selections)
        .map(n => selections[n])
        .filter(Boolean)
        .reduce((a, b) => joinNodes("AND", a, b), null);
    } else {
      const conds = C.asArray(condition);
      if (conds.length > 1) notes.push("Sigma: multiple condition entries OR-combined.");
      ast = conds
        .map(c => sigmaCondition(String(c), selections, notes))
        .filter(Boolean)
        .reduce((a, b) => joinNodes("OR", a, b), null);
    }
    return envelope(ast, logsource, meta, notes);
  }

  function sigmaSelection(name, val, notes) {
    if (Array.isArray(val)) {
      const maps = val.filter(v => v && typeof v === "object" && !Array.isArray(v));
      if (maps.length && maps.length === val.length) {
        /* list of maps = OR between maps, each map internally AND */
        const parts = maps.map(m => sigmaMap(m, notes)).filter(Boolean);
        if (!parts.length) return null;
        return parts.length === 1 ? parts[0] : C.group("OR", parts, false);
      }
      if (!maps.length) {
        /* bare string list = keywords */
        notes.push("Sigma: keyword selection '" + name + "' mapped to CommandLine contains (full-text semantics approximated).");
        const vals = val.filter(v => v != null).map(v => (typeof v === "number" ? v : String(v)));
        if (!vals.length) return null;
        if (/\|all$/i.test(name)) {
          const leaves = vals.map(v => C.leaf("CommandLine", "contains", v, false, true));
          return leaves.length === 1 ? leaves[0] : C.group("AND", leaves, false);
        }
        return C.leaf("CommandLine", "contains", vals.length === 1 ? vals[0] : vals, false, true);
      }
      notes.push("Sigma: selection '" + name + "' mixes maps and scalars — scalars ignored.");
      const parts = maps.map(m => sigmaMap(m, notes)).filter(Boolean);
      if (!parts.length) return null;
      return parts.length === 1 ? parts[0] : C.group("OR", parts, false);
    }
    if (val && typeof val === "object") return sigmaMap(val, notes);
    notes.push("Sigma: selection '" + name + "' has an unsupported scalar value — ignored.");
    return null;
  }

  function sigmaMap(m, notes) {
    const parts = Object.keys(m).map(k => sigmaField(k, m[k], notes)).filter(Boolean);
    if (!parts.length) return null;
    return parts.length === 1 ? parts[0] : C.group("AND", parts, false);
  }

  function sigmaField(key, val, notes) {
    const segs = key.split("|");
    const fname = segs[0].trim();
    const mods = segs.slice(1).map(s => s.trim().toLowerCase()).filter(Boolean);
    let op = "equals", all = false;
    for (const mod of mods) {
      if (mod === "contains") op = "contains";
      else if (mod === "startswith") op = "startswith";
      else if (mod === "endswith") op = "endswith";
      else if (mod === "re") op = "regex";
      else if (mod === "all") all = true;
      else if (mod === "gt" || mod === "gte" || mod === "lt" || mod === "lte") op = mod;
      else if (mod === "cased" || mod === "base64" || mod === "base64offset" || mod === "windash" ||
               mod === "wide" || mod === "utf16" || mod === "utf16le" || mod === "utf16be") {
        if ((mod === "base64" || mod === "base64offset" || mod === "windash") && op === "equals") op = "contains";
        notes.push("Sigma: modifier |" + mod + " on '" + fname + "' approximated by nearest operator (" + op + ") — review manually.");
      }
      else notes.push("Sigma: unknown modifier |" + mod + " on '" + fname + "' ignored.");
    }
    if (val === null || val === undefined) {
      notes.push("Sigma: null value for '" + fname + "' (field-not-present semantics) unsupported — dropped.");
      return null;
    }
    const m = C.toCanonical(fname, "sigma");
    if (Array.isArray(val)) {
      const vals = val.filter(v => v != null);
      if (!vals.length) {
        notes.push("Sigma: empty value list for '" + fname + "' — dropped.");
        return null;
      }
      if (all) {
        const leaves = vals.map(v => C.leaf(m.name, op, v, false, m.known));
        return leaves.length === 1 ? leaves[0] : C.group("AND", leaves, false);
      }
      return C.leaf(m.name, op, vals, false, m.known);
    }
    return C.leaf(m.name, op, val, false, m.known);
  }

  function sigmaWildMatch(pattern, name) {
    const re = new RegExp("^" + pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\\\*/g, ".*") + "$");
    return re.test(name);
  }

  function sigmaCondition(str, selections, notes) {
    let cstr = str;
    const pipe = cstr.indexOf("|");
    if (pipe >= 0) {
      notes.push("Sigma: aggregation condition '" + cstr.slice(pipe).trim() + "' dropped — not supported.");
      cstr = cstr.slice(0, pipe);
    }
    if (!cstr.trim()) return null;
    const toks = tokenize(cstr, { symbols: ["(", ")"], lineComment: null, verbatim: false, singleQuote: false }, notes);
    const cfg = {
      isOr: t => isWordCI(t, "or"),
      isAnd: t => isWordCI(t, "and"),
      isNot: t => isWordCI(t, "not"),
      implicitAnd: false,
      notes: notes,
      label: "Sigma condition",
      leaf: ts => sigmaCondLeaf(ts, selections, notes)
    };
    return parseFull(new TS(toks), cfg);
  }

  function sigmaCondLeaf(ts, selections, notes) {
    const t = ts.next();
    if (!t) return null;
    let quant = null;
    if (t.type === "num" && t.value === 1) quant = "1";
    else if (t.type === "word") {
      const wl = t.value.toLowerCase();
      if (wl === "all") quant = "all";
      else if (wl === "any" || wl === "1") quant = "1";
    }
    if (quant && isWordCI(ts.peek(), "of")) {
      ts.next(); /* of */
      const pt = ts.next();
      if (!pt) {
        notes.push("Sigma: incomplete '" + quant + " of' expression in condition.");
        return null;
      }
      const pat = String(pt.value);
      const names = Object.keys(selections).filter(n =>
        pat.toLowerCase() === "them" ? true : sigmaWildMatch(pat, n));
      if (!names.length) {
        notes.push("Sigma: no selections match pattern '" + pat + "' in condition.");
        return null;
      }
      const nodes = names.map(n => cloneNode(selections[n])).filter(Boolean);
      if (!nodes.length) return null;
      if (nodes.length === 1) return nodes[0];
      return C.group(quant === "all" ? "AND" : "OR", nodes, false);
    }
    if (t.type !== "word") {
      notes.push("Sigma: unexpected token '" + t.value + "' in condition.");
      return null;
    }
    if (!(t.value in selections)) {
      notes.push("Sigma: condition references unknown selection '" + t.value + "'.");
      return null;
    }
    const sel = selections[t.value];
    if (!sel) {
      notes.push("Sigma: selection '" + t.value + "' is empty — ignored in condition.");
      return null;
    }
    return cloneNode(sel);
  }

  /* =========================================================================
     4) ELASTALERT2  (YAML + Lucene query_string)
     ========================================================================= */
  function parseElastalert(text) {
    if (!text || !text.trim()) throw new Error("Empty Elastalert rule — nothing to parse.");
    const notes = [];
    const doc = yamlParse(text, notes);
    if (!doc || typeof doc !== "object" || Array.isArray(doc))
      throw new Error("Elastalert rule is not a YAML mapping — cannot parse.");

    const meta = {};
    if (doc.name != null) meta.title = String(doc.name);
    if (doc.description != null) meta.description = String(doc.description);

    const env = { notes: notes, logsource: {} };
    if (doc.index != null) {
      const idx = String(doc.index);
      notes.push("Elastalert: index '" + idx + "' noted (scoping only, not detection logic).");
      /* index family → OS product hint (event.category picks the category) */
      if (/winlogbeat/i.test(idx)) env.productHint = "windows";
      else if (/auditbeat/i.test(idx)) env.productHint = "linux";
      /* logs-endpoint.events.* is OS-agnostic — leave to value inference */
    }
    const filters = Array.isArray(doc.filter) ? doc.filter : (doc.filter ? [doc.filter] : []);
    if (!filters.length) notes.push("Elastalert: no filter entries found — empty detection.");

    const parts = [];
    for (const f of filters) {
      const node = esFilter(f, env);
      if (node) parts.push(node);
    }
    const ast = parts.reduce((a, b) => joinNodes("AND", a, b), null);
    if (env.productHint && !env.logsource.product) env.logsource.product = env.productHint;
    inferInto(env, ast, "Elastalert");
    return envelope(ast, env.logsource, meta, notes);
  }

  function esFilter(f, env) {
    if (!f || typeof f !== "object" || Array.isArray(f)) {
      env.notes.push("Elastalert: unsupported filter entry ignored.");
      return null;
    }
    if (f.query && typeof f.query === "object" && f.query.query_string &&
        f.query.query_string.query != null)
      return luceneExpr(String(f.query.query_string.query), env);
    if (f.query_string && typeof f.query_string === "object" && f.query_string.query != null)
      return luceneExpr(String(f.query_string.query), env);
    if (f.term && typeof f.term === "object") return esTermMap(f.term, env);
    if (f.terms && typeof f.terms === "object") return esTermMap(f.terms, env);
    env.notes.push("Elastalert: filter type '" + Object.keys(f).join(", ") + "' not supported — ignored.");
    return null;
  }

  function esTermMap(m, env) {
    const parts = Object.keys(m)
      .map(k => esMakeLeaf(k, "equals", m[k], false, env))
      .filter(Boolean);
    if (!parts.length) return null;
    return parts.length === 1 ? parts[0] : C.group("AND", parts, false);
  }

  function esMakeLeaf(fname, op, value, neg, env) {
    const lower = fname.toLowerCase();
    if (lower === "event.category") {
      /* product intentionally NOT taken from the row (rows default to windows);
         the index hint or value-shape inference decides the OS. */
      const row = C.findLogsource({ esCategory: String(value), product: env.productHint });
      if (row) env.logsource.category = row.category;
      else env.notes.push("Elastalert: unrecognized event.category '" + value + "' — logsource unknown.");
      return null; /* logsource scoping — removed from AST */
    }
    if (lower === "event.type") return null; /* logsource scoping — removed from AST */
    if (lower === "network.direction") {
      const v = String(value).toLowerCase();
      if (v === "outbound" || v === "egress") return C.leaf(C.F_INITIATED, "equals", "true", neg, true);
      if (v === "inbound" || v === "ingress") return C.leaf(C.F_INITIATED, "equals", "false", neg, true);
      env.notes.push("Elastalert: network.direction '" + value + "' not mapped — field kept unverified.");
      return C.leaf(fname, op, value, neg, false);
    }
    if (lower === C.ES_PROCESS_NAME) { /* process.name = bare name ≈ Image|endswith */
      env.notes.push("Elastalert: process.name (bare process name) mapped to Image endswith.");
      const op2 = op === "equals" ? "endswith" : op;
      return C.leaf("Image", op2, value, neg, true);
    }
    const m = C.toCanonical(fname, "es");
    return C.leaf(m.name, op, value, neg, m.known);
  }

  const LUCENE_OPTS = { symbols: [">=", "<=", ">", "<", ":", "(", ")"], lineComment: null, verbatim: false, singleQuote: false };

  /* Public entry: a RAW Lucene query string (no YAML wrapper). */
  function parseLucene(text) {
    if (!text || !text.trim()) throw new Error("Empty Lucene query — nothing to parse.");
    const notes = [];
    const env = { notes: notes, logsource: {} };
    const ast = luceneExpr(text, env);
    inferInto(env, ast, "Lucene");
    return envelope(ast, env.logsource, {}, notes);
  }

  function luceneExpr(str, env) {
    const notes = env.notes;
    const toks = tokenize(str, LUCENE_OPTS, notes);
    if (!toks.length) return null;
    const cfg = {
      isOr: t => isWord(t, "OR"),
      isAnd: t => isWord(t, "AND"),
      isNot: t => isWord(t, "NOT"),
      implicitAnd: true,
      implicitNote: "Lucene: implicit adjacency between terms treated as AND — verify the intended default_operator.",
      notes: notes,
      label: "Lucene",
      leaf: ts => luceneLeaf(ts, env)
    };
    return parseFull(new TS(toks), cfg);
  }

  function luceneLeaf(ts, env) {
    const notes = env.notes;
    const t = ts.next();
    if (!t) return null;
    if (t.type === "sym") {
      notes.push("Lucene: stray '" + t.value + "' ignored.");
      return null;
    }
    if (isSym(ts.peek(), ":") && t.type === "word") {
      ts.next(); /* ':' */
      const fname = t.value;
      if (fname === "_exists_") {
        const v = ts.next();
        notes.push("Lucene: _exists_:" + (v ? v.value : "?") + " existence check dropped (no portable equivalent).");
        return null;
      }
      const v = ts.peek();
      if (!v) {
        notes.push("Lucene: missing value for '" + fname + "' — term dropped.");
        return null;
      }
      if (v.type === "sym" && (v.value === ">" || v.value === "<" || v.value === ">=" || v.value === "<=")) {
        ts.next();
        const num = ts.next();
        if (!num || (num.type !== "num" && num.type !== "word")) {
          notes.push("Lucene: bad range value for '" + fname + "' — term dropped.");
          return null;
        }
        const rop = { ">": "gt", "<": "lt", ">=": "gte", "<=": "lte" }[v.value];
        return esMakeLeaf(fname, rop, num.value, false, env);
      }
      if (isSym(v, "(")) {
        ts.next();
        return luceneValueGroup(ts, env, fname);
      }
      ts.next();
      return luceneValueLeaf(fname, v, env);
    }
    /* bare term / phrase → raw text search */
    const raw = String(t.value);
    notes.push("Lucene: bare term " + (t.type === "str" ? '"' + raw + '"' : "'" + raw + "'") +
               " treated as raw text search (CommandLine contains).");
    return C.leaf("CommandLine", "contains", t.value, false, true);
  }

  function luceneValueLeaf(fname, tok, env) {
    if (tok.type === "num") return esMakeLeaf(fname, "equals", tok.value, false, env);
    if (tok.type === "str") return esMakeLeaf(fname, "equals", tok.value, false, env);
    const w = wildcardOp(String(tok.value));
    if (!w) {
      env.notes.push("Lucene: existence check " + fname + ":* dropped (no portable equivalent).");
      return null;
    }
    return esMakeLeaf(fname, w.op, w.value, false, env);
  }

  /* field:(a OR b AND c) — expression over values bound to one field */
  function luceneValueGroup(ts, env, fname) {
    const cfg = {
      isOr: t => isWord(t, "OR"),
      isAnd: t => isWord(t, "AND"),
      isNot: t => isWord(t, "NOT"),
      implicitAnd: true,
      notes: env.notes,
      label: "Lucene",
      leaf: s => {
        const v = s.next();
        if (!v) return null;
        if (v.type === "sym") {
          env.notes.push("Lucene: stray '" + v.value + "' in value group ignored.");
          return null;
        }
        return luceneValueLeaf(fname, v, env);
      }
    };
    const n = parseOrLvl(ts, cfg);
    if (isSym(ts.peek(), ")")) ts.next();
    else env.notes.push("Lucene: missing ')' in value group.");
    return n;
  }

  /* ========================================================================= */
  return { parseKQL: parseKQL, parseSPL: parseSPL, parseSigma: parseSigma,
           parseElastalert: parseElastalert, parseLucene: parseLucene };
})();
