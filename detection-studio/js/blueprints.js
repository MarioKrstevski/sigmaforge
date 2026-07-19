"use strict";

/**
 * DSBlueprints — Detection-as-Code CI/CD blueprint generator.
 *
 * Generates a production-grade GitHub Actions workflow plus a Python
 * deployment controller for shipping detection rules to Microsoft Sentinel
 * or an ElastAlert API, in single-tenant or multi-tenant (MSSP) layouts.
 *
 * Browser-global module: attaches to window.DSBlueprints. No DOM access.
 * Works under Node with a `global.window = {}` shim.
 *
 * API:
 *   DSBlueprints.generate(cfg) => {
 *     workflowYml, controllerPy,
 *     workflowPath: ".github/workflows/deploy.yml",
 *     controllerPath: "scripts/deploy_rules.py"
 *   }
 *   cfg = { platform: "sentinel"|"elastalert",
 *           branch: string   (default "main"),
 *           rulesDir: string (default "rules/"),
 *           arch: "single"|"multitenant",
 *           repo: string       (optional, "org/detection-rules" — file headers + push instructions),
 *           tenantId: string   (optional; sentinel: Azure tenant GUID, elastalert: cluster API URL),
 *           workspaceId: string(optional; sentinel: workspace name/ID, elastalert: rules namespace) }
 *
 *   repo/tenantId/workspaceId are IDENTIFIERS, never secrets — anything that
 *   looks like a credential is rejected and the placeholder/secrets behavior
 *   is kept instead.
 */
window.DSBlueprints = (function () {

  var SECRETS = {
    sentinel: [
      "AZURE_TENANT_ID",
      "AZURE_CLIENT_ID",
      "AZURE_CLIENT_SECRET",
      "AZURE_SUBSCRIPTION_ID",
      "SENTINEL_RESOURCE_GROUP",
      "SENTINEL_WORKSPACE_NAME"
    ],
    elastalert: [
      "ELASTALERT_API_URL",
      "ELASTALERT_API_TOKEN"
    ]
  };

  var TENANT_SECRETS = {
    sentinel: [
      "TENANT_A_CLIENT_ID", "TENANT_A_CLIENT_SECRET",
      "TENANT_B_CLIENT_ID", "TENANT_B_CLIENT_SECRET"
    ],
    elastalert: [
      "TENANT_A_TOKEN",
      "TENANT_B_TOKEN"
    ]
  };

  /* Identifiers only — refuse anything credential-shaped so a pasted secret
     can never be inlined into generated files. Rejected values fall back to
     the placeholder / secrets-lookup behavior. */
  function cleanIdentifier(v) {
    var s = typeof v === "string" ? v.trim() : "";
    if (!s) return "";
    s = s.replace(/['"\r\n\\]/g, "");                       // keep YAML/Python literals intact
    if (s.length > 200) return "";
    if (/(secret|password|passwd|api[_-]?key|bearer\s)/i.test(s)) return "";
    if (/^eyJ[A-Za-z0-9_-]{8,}/.test(s)) return "";          // JWT-shaped
    if (/^(ghp_|gho_|ghu_|ghs_|github_pat_|xox[baprs]-|sk-|glpat-|AKIA[0-9A-Z]{16})/.test(s)) return "";
    return s;
  }

  function cleanRepo(v) {
    var s = cleanIdentifier(v);
    if (!s) return "";
    s = s.replace(/^https?:\/\/(www\.)?github\.com\//i, "").replace(/\.git$/i, "").replace(/\/+$/, "");
    return s;
  }

  function sanitizeRulesDir(dir) {
    var d = String(dir == null || dir === "" ? "rules/" : dir).trim();
    d = d.replace(/^\.\//, "");   // strip leading ./
    d = d.replace(/\/+$/, "");    // strip trailing /
    return d === "" ? "rules" : d;
  }

  /* ------------------------------------------------------------------ *
   * GitHub Actions workflow
   * ------------------------------------------------------------------ */

  /* NAME -> NAME_CLIENT_SECRET-style env prefix for per-tenant secrets */
  function tenantEnvPrefix(name) {
    return String(name).toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  }

  function buildWorkflow(platform, arch, branch, rulesDir, ids, tenants, ruleFormat) {
    ids = ids || {};
    tenants = tenants || [];
    var label = platform === "sentinel" ? "Microsoft Sentinel" : "ElastAlert";
    var envLines = SECRETS[platform].map(function (s) {
      // Identifiers (tenant/client/subscription/resource-group/workspace/API-URL)
      // supplied by the studio form are inlined as literals; the client SECRET
      // and API tokens ALWAYS stay in GitHub Secrets.
      var LIT = {
        sentinel: {
          AZURE_TENANT_ID: ids.tenantId,
          AZURE_CLIENT_ID: ids.clientId,
          AZURE_SUBSCRIPTION_ID: ids.subscriptionId,
          SENTINEL_RESOURCE_GROUP: ids.resourceGroup,
          SENTINEL_WORKSPACE_NAME: ids.workspaceId
        },
        elastalert: { ELASTALERT_API_URL: ids.tenantId }
      };
      var lit = LIT[platform][s];
      if (lit) {
        return "          " + s + ": '" + lit + "'  # literal identifier from the studio form (not a secret)";
      }
      return "          " + s + ": \${{ secrets." + s + " }}";
    });
    if (arch === "multitenant") {
      if (tenants.length) {
        envLines.push("          # Per-tenant credentials from the tenant registry (studio form).");
        envLines.push("          # Create each of these under GitHub > Settings > Secrets.");
        tenants.forEach(function (t) {
          var p = tenantEnvPrefix(t.name);
          if (platform === "sentinel") {
            envLines.push("          " + p + "_CLIENT_ID: \${{ secrets." + p + "_CLIENT_ID }}");
            envLines.push("          " + p + "_CLIENT_SECRET: \${{ secrets." + p + "_CLIENT_SECRET }}");
          } else {
            envLines.push("          " + p + "_TOKEN: \${{ secrets." + p + "_TOKEN }}");
          }
        });
      } else {
        envLines.push("          # Multi-tenant (MSSP) pattern: store one credential set per");
        envLines.push("          # client as namespaced GitHub Secrets (TENANT_A_TOKEN,");
        envLines.push("          # TENANT_B_TOKEN, ...) and map each one here. The controller");
        envLines.push("          # resolves them by name from its TENANTS registry.");
        TENANT_SECRETS[platform].forEach(function (s) {
          envLines.push("          " + s + ": \${{ secrets." + s + " }}");
        });
      }
    }

    var repoHeader = "";
    if (ids.repo) {
      repoHeader =
        "# Repository: https://github.com/" + ids.repo + "\n" +
        "#\n" +
        "# Ready-to-paste push instructions:\n" +
        "# git remote add origin https://github.com/" + ids.repo + ".git\n" +
        "# git push -u origin " + branch + "\n";
    }

    return repoHeader + `# ---------------------------------------------------------------------------
# Detection-as-Code deployment pipeline (${label}, ${arch === "multitenant" ? "multi-tenant" : "single-tenant"})
#
# Trigger: push to '${branch}' touching anything under '${rulesDir}/'.
# Job 1 computes exactly which rule files changed; Job 2 deploys only those,
# gated behind the 'production' environment (add required reviewers there for
# a manual approval step).
# ---------------------------------------------------------------------------
name: Deploy Detection Rules (${label})

on:
  push:
    branches: [${branch}]
    paths: ['${rulesDir}/**']
  # Allow manual re-runs from the Actions tab.
  workflow_dispatch:

# Principle of least privilege: this pipeline only reads the repository.
permissions:
  contents: read

jobs:
  # -------------------------------------------------------------------------
  # Job 1 — figure out which rule files this push actually modified, so we
  # only redeploy the delta instead of the whole rule library.
  # -------------------------------------------------------------------------
  detect-changes:
    runs-on: ubuntu-latest
    outputs:
      files: \${{ steps.changed.outputs.all_changed_files }}
      any: \${{ steps.changed.outputs.any_changed }}
    steps:
      - name: Check out repository (full history for diffing)
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Detect changed rule files
        id: changed
        uses: tj-actions/changed-files@v45
        with:
          files: ${rulesDir}/**
          separator: ' '

  # -------------------------------------------------------------------------
  # Job 2 — deploy the changed rules to ${label}. Skipped entirely when the
  # push touched no rule files.
  # -------------------------------------------------------------------------
  deploy:
    needs: detect-changes
    if: needs.detect-changes.outputs.any == 'true'
    runs-on: ubuntu-latest
    environment: production
    steps:
      - name: Check out repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install controller dependencies
        run: pip install requests pyyaml
${ruleFormat === "sigma" ? `
      # -----------------------------------------------------------------------
      # Repo stores Sigma YAML: convert each changed rule with sigma-cli
      # (pySigma) — the battle-tested reference converter — before deploying.
      # ${platform === "sentinel"
        ? "Target 'kusto' + pipeline 'microsoft_xdr' emits Defender/Sentinel KQL\n      # (maps process_creation -> DeviceProcessEvents for every OS)."
        : "Target 'lucene' + pipeline 'ecs_windows' emits an Elastic query string\n      # the controller wraps into an ElastAlert rule."}
      # -----------------------------------------------------------------------
      - name: Convert Sigma rules with sigma-cli
        run: |
          pip install sigma-cli ${platform === "sentinel" ? "pysigma-backend-kusto" : "pysigma-backend-elasticsearch"}
          mkdir -p converted
          for f in \${{ needs.detect-changes.outputs.files }}; do
            base="$(basename "$f")"
            rid="\${base%.*}"
            ${platform === "sentinel"
              ? 'sigma convert -t kusto -p microsoft_xdr "$f" > "converted/\${rid}.query"'
              : 'sigma convert -t lucene -p ecs_windows "$f" > "converted/\${rid}.query"'}
            echo "[+] converted $f -> converted/\${rid}.query"
          done
` : ""}
      - name: Deploy changed rules to ${label}
        # Credentials are injected from the enterprise vault (GitHub Secrets)
        # as environment variables — never committed to the repository.
        env:
${envLines.join("\n")}
        run: |
          python scripts/deploy_rules.py --platform ${platform} --changed-files "\${{ needs.detect-changes.outputs.files }}"${ruleFormat === "sigma" ? " --converted-dir converted" : ""}
`;
  }

  /* ------------------------------------------------------------------ *
   * Python deployment controller
   * ------------------------------------------------------------------ */

  /* Render one TENANTS[] python entry from a studio-form tenant row. */
  function tenantEntryPy(platform, t) {
    var p = tenantEnvPrefix(t.name);
    var todo = function (v, hint) { return v ? "  # <- from the studio form" : "  # TODO: replace with " + hint; };
    if (platform === "sentinel") {
      return '    {\n' +
        '        "name": "' + t.name + '",\n' +
        '        "api_endpoint": "https://management.azure.com/subscriptions/' + (t.subscriptionId || "00000000-0000-0000-0000-000000000000") +
          '/resourceGroups/' + (t.resourceGroup || "rg-" + t.name.toLowerCase() + "-security") +
          '/providers/Microsoft.OperationalInsights/workspaces/' + (t.workspaceId || "law-" + t.name.toLowerCase()) + '",' +
          todo(t.subscriptionId && t.resourceGroup && t.workspaceId, "this tenant's workspace resource path") + '\n' +
        '        "token_auth_url": "https://login.microsoftonline.com/' + (t.tenantId || "00000000-0000-0000-0000-000000000000") + '/oauth2/v2.0/token",' +
          todo(t.tenantId, "this tenant's Entra ID token endpoint") + '\n' +
        '        "workspace_id": "' + (t.workspaceId || "law-" + t.name.toLowerCase()) + '",' + todo(t.workspaceId, "this tenant's workspace name/ID") + '\n' +
        '        "client_id_env": "' + p + '_CLIENT_ID",  # app-registration id, injected by the workflow\n' +
        '        "client_secret_env": "' + p + '_CLIENT_SECRET",  # secret name in GitHub Secrets — never a value\n' +
        '    },';
    }
    return '    {\n' +
      '        "name": "' + t.name + '",\n' +
      '        "api_endpoint": "' + (t.tenantId || "https://elastalert." + t.name.toLowerCase() + ".example.com/api") + '",' +
        todo(t.tenantId, "this tenant's ElastAlert API base URL") + '\n' +
      '        "workspace_id": "' + (t.workspaceId || t.name.toLowerCase() + "-prod") + '",' + todo(t.workspaceId, "this tenant's cluster/namespace identifier") + '\n' +
      '        "token_env": "' + p + '_TOKEN",  # secret name in GitHub Secrets — never a value\n' +
      '    },';
  }

  function buildController(platform, arch, rulesDir, ids, tenants) {
    ids = ids || {};
    tenants = tenants || [];
    var isSentinel = platform === "sentinel";
    var isMulti = arch === "multitenant";
    var label = isSentinel ? "Microsoft Sentinel" : "ElastAlert";

    // ---- header + imports -------------------------------------------------
    var py = `#!/usr/bin/env python3
"""Detection-as-Code deployment controller for ${label} (${isMulti ? "multi-tenant" : "single-tenant"}).

Flow
----
1. A push to the repository modifies one or more rule files under '${rulesDir}/'.
2. The GitHub Actions workflow (.github/workflows/deploy.yml) uses
   tj-actions/changed-files to compute the exact set of changed paths and
   invokes this script with --changed-files, a single space-separated string.
3. This script filters that list down to rule documents (.yml/.yaml/.json)
   under '${rulesDir}/', derives a stable rule ID from each filename, and pushes
   each rule to ${label} via an idempotent REST PUT — create and update are
   the same operation, so re-runs are safe.

Credentials are read exclusively from environment variables injected by the
workflow from GitHub Secrets. No secret value is ever hardcoded here.
"""

import argparse
import json
import os
import sys

import requests
import yaml

# Repository directory that holds deployable rule documents.
RULES_DIR = "${rulesDir}"

# Platform this controller was generated for (sanity-checked in main()).
PLATFORM = "${platform}"
`;
    if (ids.repo) {
      py = py.replace('"""\n\nimport',
        '\nRepository: https://github.com/' + ids.repo + '\n"""\n\nimport');
    }

    if (isSentinel) {
      py += `
# Azure SecurityInsights (Sentinel) REST API version for alertRules.
API_VERSION = "2023-02-01"
`;
    }

    // ---- configuration section -------------------------------------------
    if (!isMulti) {
      if (isSentinel) {
        py += `

# ---------------------------------------------------------------------------
# Single-tenant configuration — every value arrives via GitHub Secrets.
# >>> REPLACE nothing here; configure the secrets in
#     GitHub > Settings > Secrets and variables > Actions.
# ---------------------------------------------------------------------------
CONFIG = {
    "tenant_id": os.environ.get("AZURE_TENANT_ID", "${ids.tenantId || ""}"),${ids.tenantId ? "  # <- from the studio form (identifier, not a secret)" : ""}
    "client_id": os.environ.get("AZURE_CLIENT_ID", "${ids.clientId || ""}"),${ids.clientId ? "  # <- from the studio form (app-registration id, not a secret)" : ""}
    "client_secret": os.environ.get("AZURE_CLIENT_SECRET", ""),  # SECRET — GitHub Secrets only, never inlined
    "subscription_id": os.environ.get("AZURE_SUBSCRIPTION_ID", "${ids.subscriptionId || ""}"),${ids.subscriptionId ? "  # <- from the studio form (identifier, not a secret)" : ""}
    "resource_group": os.environ.get("SENTINEL_RESOURCE_GROUP", "${ids.resourceGroup || ""}"),${ids.resourceGroup ? "  # <- from the studio form (identifier, not a secret)" : ""}
    "workspace_name": os.environ.get("SENTINEL_WORKSPACE_NAME", "${ids.workspaceId || ""}"),${ids.workspaceId ? "  # <- from the studio form (identifier, not a secret)" : ""}
}
`;
      } else {
        py += `

# ---------------------------------------------------------------------------
# Single-tenant configuration — every value arrives via GitHub Secrets.
# >>> REPLACE nothing here; configure the secrets in
#     GitHub > Settings > Secrets and variables > Actions.
#     ELASTALERT_API_URL example: https://elastalert.example.com/api
# ---------------------------------------------------------------------------
CONFIG = {
    "api_url": os.environ.get("ELASTALERT_API_URL", "${ids.tenantId || ""}"),${ids.tenantId ? "  # <- cluster API URL from the studio form" : ""}
    "api_token": os.environ.get("ELASTALERT_API_TOKEN", ""),
    "rules_namespace": os.environ.get("ELASTALERT_RULES_NAMESPACE", "${ids.workspaceId || "default"}"),${ids.workspaceId ? "  # <- from the studio form" : ""}
}
`;
      }
    } else if (isSentinel) {
      if (tenants.length) {
        py += "\n\n" +
          "# ---------------------------------------------------------------------------\n" +
          "# Multi-tenant (MSSP) registry — generated from the studio Tenant Registry\n" +
          "# form, one entry per client workspace. Credentials are NOT stored here —\n" +
          "# only the *names* of the environment variables (GitHub Secrets) that hold\n" +
          "# them: create <NAME>_CLIENT_ID / <NAME>_CLIENT_SECRET per tenant.\n" +
          "# ---------------------------------------------------------------------------\n" +
          "TENANTS = [\n" +
          tenants.map(function (t) { return tenantEntryPy("sentinel", t); }).join("\n") +
          "\n]\n";
      } else {
      py += `

# ---------------------------------------------------------------------------
# Multi-tenant (MSSP) registry. One entry per client workspace.
# Credentials are NOT stored here — only the *names* of the environment
# variables (GitHub Secrets) that hold them.
# ---------------------------------------------------------------------------
TENANTS = [
    {
        "name": "Client_A",${(ids.tenantId || ids.workspaceId) ? "  # seeded from the studio form" : ""}
        # >>> REPLACE the subscription / resource group segments below.
        "api_endpoint": "https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-client-a-security/providers/Microsoft.OperationalInsights/workspaces/${ids.workspaceId || "law-client-a"}",${ids.workspaceId ? "  # workspace from the studio form" : "  # TODO: replace with your tenant's workspace resource path"}
        "token_auth_url": "https://login.microsoftonline.com/${ids.tenantId || "00000000-0000-0000-0000-00000000000a"}/oauth2/v2.0/token",${ids.tenantId ? "  # tenant from the studio form" : "  # TODO: replace with your tenant's Entra ID token endpoint"}
        "workspace_id": "${ids.workspaceId || "00000000-0000-0000-0000-0000000000a1"}",${ids.workspaceId ? "  # <- from the studio form" : "  # TODO: replace with your tenant's Log Analytics workspace GUID"}
        "client_id_env": "TENANT_A_CLIENT_ID",  # TODO: replace with your tenant's client-id secret name
        "client_secret_env": "TENANT_A_CLIENT_SECRET",  # TODO: replace with your tenant's client-secret secret name
    },
    {
        "name": "Client_B",
        # >>> REPLACE the subscription / resource group / workspace segments below.
        "api_endpoint": "https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-client-b-security/providers/Microsoft.OperationalInsights/workspaces/law-client-b",  # TODO: replace with your tenant's workspace resource path
        "token_auth_url": "https://login.microsoftonline.com/00000000-0000-0000-0000-00000000000b/oauth2/v2.0/token",  # TODO: replace with your tenant's Entra ID token endpoint
        "workspace_id": "00000000-0000-0000-0000-0000000000b1",  # TODO: replace with your tenant's Log Analytics workspace GUID
        "client_id_env": "TENANT_B_CLIENT_ID",  # TODO: replace with your tenant's client-id secret name
        "client_secret_env": "TENANT_B_CLIENT_SECRET",  # TODO: replace with your tenant's client-secret secret name
    },
]
`;
      }
    } else {
      if (tenants.length) {
        py += "\n\n" +
          "# ---------------------------------------------------------------------------\n" +
          "# Multi-tenant (MSSP) registry — generated from the studio Tenant Registry\n" +
          "# form, one entry per client ElastAlert API. Credentials are NOT stored\n" +
          "# here — only the *names* of the environment variables (GitHub Secrets)\n" +
          "# that hold them: create <NAME>_TOKEN per tenant.\n" +
          "# ---------------------------------------------------------------------------\n" +
          "TENANTS = [\n" +
          tenants.map(function (t) { return tenantEntryPy("elastalert", t); }).join("\n") +
          "\n]\n";
      } else {
      py += `

# ---------------------------------------------------------------------------
# Multi-tenant (MSSP) registry. One entry per client ElastAlert API.
# Credentials are NOT stored here — only the *names* of the environment
# variables (GitHub Secrets) that hold them (TENANT_A_TOKEN pattern).
# ---------------------------------------------------------------------------
TENANTS = [
    {
        "name": "Client_A",${(ids.tenantId || ids.workspaceId) ? "  # seeded from the studio form" : ""}
        "api_endpoint": "${ids.tenantId || "https://elastalert.client-a.example.com/api"}",${ids.tenantId ? "  # <- cluster API URL from the studio form" : "  # TODO: replace with your tenant's ElastAlert API base URL"}
        "token_auth_url": "https://auth.client-a.example.com/oauth2/token",  # TODO: replace with your tenant's token endpoint (unused with static Bearer tokens)
        "workspace_id": "${ids.workspaceId || "client-a-prod"}",${ids.workspaceId ? "  # <- from the studio form" : "  # TODO: replace with your tenant's cluster/workspace identifier"}
        "token_env": "TENANT_A_TOKEN",  # TODO: per-tenant GitHub Secret holding the API token
    },
    {
        "name": "Client_B",
        "api_endpoint": "https://elastalert.client-b.example.com/api",  # TODO: replace with your tenant's ElastAlert API base URL
        "token_auth_url": "https://auth.client-b.example.com/oauth2/token",  # TODO: replace with your tenant's token endpoint (unused with static Bearer tokens)
        "workspace_id": "client-b-prod",  # TODO: replace with your tenant's cluster/workspace identifier
        "token_env": "TENANT_B_TOKEN",  # TODO: per-tenant GitHub Secret holding the API token
    },
]
`;
      }
    }

    // ---- shared helpers ---------------------------------------------------
    py += `

def load_rule(filepath):
    """Load a rule document from disk, dispatching on file extension."""
    with open(filepath, "r", encoding="utf-8") as fh:
        if filepath.endswith(".json"):
            rule = json.load(fh)
        else:
            rule = yaml.safe_load(fh)
    if not isinstance(rule, dict):
        raise ValueError(f"{filepath} did not parse to a mapping/object")
    return rule


# Directory holding sigma-cli-converted queries (set via --converted-dir by
# the workflow when the repository stores Sigma YAML). Empty = rules are
# already native and deploy as-is.
CONVERTED_DIR = ""


def load_converted(rule_id):
    """Return the pySigma-converted query for rule_id, if the CI step made one."""
    if not CONVERTED_DIR:
        return None
    path = os.path.join(CONVERTED_DIR, rule_id + ".query")
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip() or None
`;

    // ---- OAuth helper (sentinel only) ------------------------------------
    if (isSentinel && !isMulti) {
      py += `

def get_access_token(config):
    """Fetch an OAuth2 access token via the client-credentials grant.

    Standard Entra ID flow: POST the app registration's client id/secret to
    the tenant token endpoint and receive a bearer token scoped to ARM.
    """
    # >>> REPLACE the login host only for sovereign clouds
    #     (e.g. login.microsoftonline.us for Azure Government).
    token_url = f"https://login.microsoftonline.com/{config['tenant_id']}/oauth2/v2.0/token"
    resp = requests.post(
        token_url,
        data={
            "grant_type": "client_credentials",
            "client_id": config["client_id"],
            "client_secret": config["client_secret"],
            "scope": "https://management.azure.com/.default",
        },
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]
`;
    } else if (isSentinel && isMulti) {
      py += `

def get_access_token(tenant):
    """Fetch an OAuth2 access token for one tenant (client-credentials grant).

    The client id/secret are resolved from environment variables whose names
    are declared in the tenant record — the values live in GitHub Secrets.
    """
    client_id = os.environ.get(tenant["client_id_env"], "")
    client_secret = os.environ.get(tenant["client_secret_env"], "")
    resp = requests.post(
        tenant["token_auth_url"],
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": "https://management.azure.com/.default",
        },
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]
`;
    }

    // ---- deploy_rule ------------------------------------------------------
    if (isSentinel && !isMulti) {
      py += `

def deploy_rule(config, filepath):
    """Idempotently PUT one analytics rule into the Sentinel workspace."""
    rule = load_rule(filepath)

    # SIEM REST APIs embed the rule ID directly in the resource path, so it
    # must be a clean identifier: strip directories and every extension.
    rule_id = os.path.basename(filepath).replace('.json', '').replace('.yml', '').replace('.yaml', '')

    token = get_access_token(config)
    # >>> REPLACE nothing below for public Azure; the path is the standard
    #     Microsoft.SecurityInsights alertRules resource.
    url = (
        f"https://management.azure.com/subscriptions/{config['subscription_id']}"
        f"/resourceGroups/{config['resource_group']}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{config['workspace_name']}"
        f"/providers/Microsoft.SecurityInsights/alertRules/{rule_id}"
        f"?api-version={API_VERSION}"
    )
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    # Accept either a full ARM-shaped document ({kind, properties}) or a bare
    # properties mapping and wrap it as a Scheduled rule.
    payload = {
        "kind": rule.get("kind", "Scheduled"),
        "properties": rule.get("properties", rule),
    }
    # Sigma-in-repo mode: prefer the KQL that sigma-cli produced in CI.
    converted = load_converted(rule_id)
    if converted:
        payload["properties"]["query"] = converted
    resp = requests.put(url, headers=headers, json=payload, timeout=60)
    resp.raise_for_status()
    return resp.status_code
`;
    } else if (isSentinel && isMulti) {
      py += `

def deploy_rule(tenant, filepath):
    """Idempotently PUT one analytics rule into one tenant's workspace."""
    rule = load_rule(filepath)

    # SIEM REST APIs embed the rule ID directly in the resource path, so it
    # must be a clean identifier: strip directories and every extension.
    rule_id = os.path.basename(filepath).replace('.json', '').replace('.yml', '').replace('.yaml', '')

    token = get_access_token(tenant)
    url = (
        f"{tenant['api_endpoint']}"
        f"/providers/Microsoft.SecurityInsights/alertRules/{rule_id}"
        f"?api-version={API_VERSION}"
    )
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    # Accept either a full ARM-shaped document ({kind, properties}) or a bare
    # properties mapping and wrap it as a Scheduled rule.
    payload = {
        "kind": rule.get("kind", "Scheduled"),
        "properties": rule.get("properties", rule),
    }
    # Sigma-in-repo mode: prefer the KQL that sigma-cli produced in CI.
    converted = load_converted(rule_id)
    if converted:
        payload["properties"]["query"] = converted
    resp = requests.put(url, headers=headers, json=payload, timeout=60)
    resp.raise_for_status()
    return resp.status_code
`;
    } else if (!isSentinel && !isMulti) {
      py += `

def deploy_rule(config, filepath):
    """Idempotently PUT one rule to the ElastAlert management API."""
    rule = load_rule(filepath)

    # SIEM REST APIs embed the rule ID directly in the resource path, so it
    # must be a clean identifier: strip directories and every extension.
    rule_id = os.path.basename(filepath).replace('.json', '').replace('.yml', '').replace('.yaml', '')

    # >>> REPLACE ELASTALERT_API_URL (GitHub Secret) with your real API base,
    #     e.g. https://elastalert.example.com/api
    url = f"{config['api_url'].rstrip('/')}/rules/{rule_id}"
    headers = {
        "Authorization": f"Bearer {config['api_token']}",
        "Content-Type": "application/json",
    }
    # Sigma-in-repo mode: wrap the Lucene query sigma-cli produced in CI
    # into a minimal ElastAlert rule scaffold (tune type/index/alert to taste).
    converted = load_converted(rule_id)
    if converted:
        rule = {
            "name": rule_id,
            "type": "any",
            "index": "winlogbeat-*",
            "filter": [{"query": {"query_string": {"query": converted}}}],
            "alert": ["debug"],
        }
    payload = {"rule_id": rule_id, "rule": rule}
    resp = requests.put(url, headers=headers, json=payload, timeout=60)
    resp.raise_for_status()
    return resp.status_code
`;
    } else {
      py += `

def deploy_rule(tenant, filepath):
    """Idempotently PUT one rule to one tenant's ElastAlert management API."""
    rule = load_rule(filepath)

    # SIEM REST APIs embed the rule ID directly in the resource path, so it
    # must be a clean identifier: strip directories and every extension.
    rule_id = os.path.basename(filepath).replace('.json', '').replace('.yml', '').replace('.yaml', '')

    # Per-tenant static Bearer token resolved from the environment variable
    # named in the tenant record (value lives in GitHub Secrets).
    token = os.environ.get(tenant["token_env"], "")

    # >>> REPLACE tenant api_endpoint values in TENANTS with real base URLs.
    url = f"{tenant['api_endpoint'].rstrip('/')}/rules/{rule_id}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    # Sigma-in-repo mode: wrap the Lucene query sigma-cli produced in CI
    # into a minimal ElastAlert rule scaffold (tune type/index/alert to taste).
    converted = load_converted(rule_id)
    if converted:
        rule = {
            "name": rule_id,
            "type": "any",
            "index": "winlogbeat-*",
            "filter": [{"query": {"query_string": {"query": converted}}}],
            "alert": ["debug"],
        }
    payload = {"rule_id": rule_id, "rule": rule}
    resp = requests.put(url, headers=headers, json=payload, timeout=60)
    resp.raise_for_status()
    return resp.status_code
`;
    }

    // ---- main -------------------------------------------------------------
    py += `

def main():
    parser = argparse.ArgumentParser(
        description="Deploy changed detection rules to ${label}."
    )
    parser.add_argument(
        "--platform",
        required=True,
        choices=["sentinel", "elastalert"],
        help="Target SIEM platform (must match what this controller was generated for).",
    )
    parser.add_argument(
        "--changed-files",
        required=True,
        help="Space-separated list of changed file paths, as produced by tj-actions/changed-files.",
    )
    parser.add_argument(
        "--converted-dir",
        default="",
        help="Directory of sigma-cli-converted queries (Sigma-in-repo mode); empty = deploy rules as-is.",
    )
    args = parser.parse_args()

    global CONVERTED_DIR
    CONVERTED_DIR = args.converted_dir

    if args.platform != PLATFORM:
        print(f"[!] Controller was generated for '{PLATFORM}' but invoked with '{args.platform}'. Aborting.")
        sys.exit(2)

    # The workflow hands us one big space-separated string; str.split() with
    # no argument also collapses repeated whitespace safely.
    candidates = args.changed_files.split()
    changed_files = [
        p for p in candidates
        if p.startswith(RULES_DIR + "/") and p.endswith((".yml", ".yaml", ".json"))
    ]

    if not changed_files:
        print("[+] No deployable rule files in the change set. Nothing to do.")
        return

    print(f"[+] {len(changed_files)} rule file(s) queued for deployment:")
    for filepath in changed_files:
        print(f"[+]   - {filepath}")

    failures = 0
`;

    if (isMulti) {
      py += `    for tenant in TENANTS:
        print(f"[+] ==== Deploying to tenant: {tenant['name']} ====")
        for filepath in changed_files:
            try:
                status = deploy_rule(tenant, filepath)
                print(f"[+] Deployed {filepath} -> {tenant['name']} (HTTP {status})")
            except Exception as exc:  # noqa: BLE001 - report and continue
                failures += 1
                print(f"[!] FAILED {filepath} -> {tenant['name']}: {exc}")
`;
    } else {
      py += `    for filepath in changed_files:
        try:
            status = deploy_rule(CONFIG, filepath)
            print(f"[+] Deployed {filepath} (HTTP {status})")
        except Exception as exc:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"[!] FAILED {filepath}: {exc}")
`;
    }

    py += `
    if failures:
        print(f"[!] {failures} deployment(s) failed.")
        sys.exit(1)
    print("[+] All rules deployed successfully.")


if __name__ == "__main__":
    main()
`;

    return py;
  }

  /* ------------------------------------------------------------------ *
   * Public API
   * ------------------------------------------------------------------ */

  function generate(cfg) {
    cfg = cfg || {};
    var platform = cfg.platform === "elastalert" ? "elastalert" : "sentinel";
    var branch = (typeof cfg.branch === "string" && cfg.branch.trim() !== "")
      ? cfg.branch.trim() : "main";
    var rulesDir = sanitizeRulesDir(cfg.rulesDir);
    var arch = cfg.arch === "multitenant" ? "multitenant" : "single";
    /* deployment identity from the studio form (identifiers, never secrets) */
    var ids = {
      repo: cleanRepo(cfg.repo),
      tenantId: cleanIdentifier(cfg.tenantId),
      workspaceId: cleanIdentifier(cfg.workspaceId),
      clientId: cleanIdentifier(cfg.clientId),
      subscriptionId: cleanIdentifier(cfg.subscriptionId),
      resourceGroup: cleanIdentifier(cfg.resourceGroup)
    };
    /* multi-tenant registry rows from the studio form (identifiers only) */
    var tenants = (Array.isArray(cfg.tenants) ? cfg.tenants : [])
      .map(function (t) {
        t = t || {};
        return {
          name: cleanIdentifier(t.name),
          tenantId: cleanIdentifier(t.tenantId),
          subscriptionId: cleanIdentifier(t.subscriptionId),
          resourceGroup: cleanIdentifier(t.resourceGroup),
          workspaceId: cleanIdentifier(t.workspaceId)
        };
      })
      .filter(function (t) { return t.name; });
    var ruleFormat = cfg.ruleFormat === "sigma" ? "sigma" : "native";

    return {
      workflowYml: buildWorkflow(platform, arch, branch, rulesDir, ids, tenants, ruleFormat),
      controllerPy: buildController(platform, arch, rulesDir, ids, tenants),
      workflowPath: ".github/workflows/deploy.yml",
      controllerPath: "scripts/deploy_rules.py"
    };
  }

  return { generate: generate };
})();
