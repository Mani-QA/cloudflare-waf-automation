import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const ENV_PATH = path.join(ROOT_DIR, '.env');
export const INTEL_PATH = path.join(ROOT_DIR, 'state', 'threat-intel.json');
export const CF_API_BASE = 'https://api.cloudflare.com/client/v4';
export const PHASE = 'http_request_firewall_custom';
export const FREE_PLAN_RULE_LIMIT = 5;
export const MAX_EXPRESSION_LENGTH = 4096;

function parseDotEnv(envPath) {
  if (!fs.existsSync(envPath)) return {};
  const content = fs.readFileSync(envPath, 'utf8');
  const vars = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    vars[key] = val;
  }
  return vars;
}

export function loadCredentials() {
  const fileVars = parseDotEnv(ENV_PATH);
  const accountId =
    process.env.CF_ACCOUNT_ID || process.env.ACCOUNT || fileVars.CF_ACCOUNT_ID || fileVars.ACCOUNT || '';
  const token =
    process.env.CF_API_TOKEN || process.env.TOKEN || fileVars.CF_API_TOKEN || fileVars.TOKEN || '';
  const geminiApiKey =
    process.env.GEMINI_API_KEY || fileVars.GEMINI_API_KEY || '';

  if (!accountId || !token) {
    throw new Error(
      'Cloudflare credentials missing. Set CF_ACCOUNT_ID and CF_API_TOKEN in environment or ACCOUNT and TOKEN in .env'
    );
  }
  return { accountId, token, geminiApiKey };
}

export function loadThreatIntel(intelPath = INTEL_PATH) {
  if (!fs.existsSync(intelPath)) {
    throw new Error(`Missing threat intel file at ${intelPath}`);
  }
  return JSON.parse(fs.readFileSync(intelPath, 'utf8'));
}

export function saveThreatIntel(intel, intelPath = INTEL_PATH) {
  fs.mkdirSync(path.dirname(intelPath), { recursive: true });
  fs.writeFileSync(intelPath, `${JSON.stringify(intel, null, 2)}\n`, 'utf8');
}

function escapeWirefilterString(val) {
  return String(val).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function joinWithinBudget(clauses, prefix, suffix, separator, maxLen = MAX_EXPRESSION_LENGTH) {
  const kept = [];
  let currentLen = prefix.length + suffix.length;
  for (const clause of clauses) {
    const addition = (kept.length > 0 ? separator.length : 0) + clause.length;
    if (currentLen + addition > maxLen) break;
    kept.push(clause);
    currentLen += addition;
  }
  return `${prefix}${kept.join(separator)}${suffix}`;
}

export function buildManagedRulesFromIntel(intel) {
  const countryTokens = (intel.countries ?? []).map((c) => `"${escapeWirefilterString(c)}"`);
  const countriesExpr = joinWithinBudget(countryTokens, '(ip.geoip.country in {', '})', ' ');

  const pathClauses = [
    ...(intel.pathContains ?? []).map(
      (item) => `lower(http.request.uri.path) contains "${escapeWirefilterString(item.value.toLowerCase())}"`
    ),
    ...(intel.pathSuffixes ?? []).map((item) => {
      const val = item.value;
      if (val === '~') {
        return `ends_with(http.request.uri.path, "${escapeWirefilterString(val)}")`;
      }
      return `ends_with(lower(http.request.uri.path), "${escapeWirefilterString(val.toLowerCase())}")`;
    }),
  ];
  const pathsExpr = joinWithinBudget(pathClauses, '(', ')', ' or ');

  const uaClauses = [
    ...(intel.userAgentExact ?? []).map(
      (val) => `http.user_agent eq "${escapeWirefilterString(val)}"`
    ),
    ...(intel.userAgentStartsWith ?? []).map(
      (val) => `starts_with(lower(http.user_agent), "${escapeWirefilterString(val.toLowerCase())}")`
    ),
    ...(intel.userAgentContains ?? []).map(
      (item) => `lower(http.user_agent) contains "${escapeWirefilterString(item.value.toLowerCase())}"`
    ),
  ];
  const uaExpr = joinWithinBudget(uaClauses, '(not cf.client.bot) and (', ')', ' or ');

  const ipTokens = (intel.ips ?? []).map((item) => item.ip);
  const ipsExpr = joinWithinBudget(ipTokens, '(ip.src in {', '})', ' ');

  const rules = [
    {
      ref: 'managed_block_high_risk_countries',
      description: 'block-high-risk-countries',
      action: 'block',
      enabled: true,
      expression: countriesExpr,
    },
    {
      ref: 'managed_block_sensitive_paths',
      description: 'block-sensitive-paths',
      action: 'block',
      enabled: true,
      expression: pathsExpr,
    },
    {
      ref: 'managed_block_bad_bot_scanners',
      description: 'block-bad-bot-scanners',
      action: 'block',
      enabled: true,
      expression: uaExpr,
    },
  ];

  if (ipTokens.length > 0) {
    rules.push({
      ref: 'managed_block_repeat_scanner_ips',
      description: 'block-repeat-scanner-ips',
      action: 'block',
      enabled: true,
      expression: ipsExpr,
    });
  }

  return rules;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function cfRequest(
  endpoint,
  token,
  { method = 'GET', body = null, allow404 = false } = {}
) {
  const maxAttempts = 5;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const res = await fetch(`${CF_API_BASE}${endpoint}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body !== null ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== null ? JSON.stringify(body) : undefined,
    });

    if (res.status === 429 && attempt < maxAttempts) {
      const retryAfter = Number(res.headers.get('retry-after'));
      const waitMs =
        Number.isFinite(retryAfter) && retryAfter > 0
          ? retryAfter * 1000
          : 500 * 2 ** (attempt - 1);
      await sleep(waitMs);
      continue;
    }

    if (allow404 && res.status === 404) {
      return { notFound: true, status: 404, data: null };
    }

    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { raw: text };
    }

    if (!res.ok || (data && data.success === false)) {
      const errors = Array.isArray(data?.errors)
        ? data.errors.map((e) => `[${e.code ?? res.status}] ${e.message}`).join('; ')
        : `HTTP ${res.status}`;
      const err = new Error(errors);
      err.status = res.status;
      err.data = data;
      throw err;
    }

    return { notFound: false, status: res.status, data };
  }
  throw new Error(`Exceeded retry attempts for ${method} ${endpoint}`);
}

export async function listAllZones(accountId, token) {
  const zones = [];
  let page = 1;
  let totalPages = 1;
  do {
    const { data } = await cfRequest(
      `/zones?account.id=${encodeURIComponent(accountId)}&per_page=50&page=${page}`,
      token
    );
    if (Array.isArray(data.result)) {
      zones.push(...data.result);
    }
    totalPages = data.result_info?.total_pages ?? 1;
    page++;
  } while (page <= totalPages);
  return zones;
}
