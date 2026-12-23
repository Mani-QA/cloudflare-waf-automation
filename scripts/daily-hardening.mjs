import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { collectObservabilitySummary, topN } from '../analyze-observability.mjs';
import { applyWafRules } from '../apply-waf-rules.mjs';
import { INTEL_PATH, ROOT_DIR, loadCredentials, loadThreatIntel, saveThreatIntel } from '../lib/config.mjs';

const DOCS_HISTORY_PATH = path.join(ROOT_DIR, 'docs', 'data', 'history.json');
const DOCS_INTEL_PATH = path.join(ROOT_DIR, 'docs', 'data', 'threat-intel.json');

const FALLBACK_GEMINI_MODEL = 'gemini-3.5-flash-lite';
const DYNAMIC_IP_TTL_DAYS = 14;
const MIN_CONFIDENCE = 0.85;
const MAX_NEW_IPS_PER_RUN = 15;
const MAX_NEW_PATHS_PER_RUN = 10;
const MAX_NEW_UAS_PER_RUN = 10;

const PROTECTED_PATH_PREFIXES = [
  '/',
  '/api',
  '/blog',
  '/robots.txt',
  '/sitemap.xml',
  '/favicon.ico',
  '/.well-known',
  '/assets',
  '/static',
  '/images',
  '/css',
  '/js',
];

const GENERIC_UA_TOKENS = new Set([
  'mozilla',
  'mozilla/5.0',
  'chrome',
  'safari',
  'firefox',
  'edge',
  'edg',
  'applewebkit',
  'gecko',
  'khtml',
  'windows',
  'linux',
  'macintosh',
  'android',
  'iphone',
  'ipad',
  'mobile',
  'x86_64',
  'win64',
  'x64',
  // Playwright CI tests run headless Chromium against qademo.com;
  // blocking this UA breaks the scheduled test suite.
  'headlesschrome',
]);

function parseArgs(argv) {
  const opts = {
    hours: Number(process.env.LOOKBACK_HOURS || 24),
    dryRun: process.env.DRY_RUN === 'true',
  };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--hours' && argv[i + 1]) {
      opts.hours = Number(argv[++i]);
    } else if (argv[i] === '--dry-run') {
      opts.dryRun = true;
    }
  }
  return opts;
}

function isProtectedIp(ip) {
  const kind = net.isIP(ip);
  if (kind === 0) return true;
  if (kind === 4) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
    return true;
  }
  // Cloudflare Workers / WARP egress IPv6 prefix observed in logs
  if (lower.startsWith('2a06:98c0:3600:')) return true;
  return false;
}

function isProtectedPath(p) {
  if (!p || typeof p !== 'string') return true;
  const lower = p.trim().toLowerCase();
  if (lower.length < 5 || lower.includes(' ')) return true;
  if (PROTECTED_PATH_PREFIXES.includes(lower)) return true;
  if (lower.startsWith('/.well-known')) return true;
  return false;
}

function isProtectedUa(ua) {
  if (!ua || typeof ua !== 'string') return true;
  const lower = ua.trim().toLowerCase();
  if (lower.length < 4) return true;
  if (GENERIC_UA_TOKENS.has(lower)) return true;
  return false;
}

async function resolveLatestGeminiModel(apiKey) {
  if (process.env.GEMINI_MODEL) {
    return process.env.GEMINI_MODEL;
  }
  try {
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}&pageSize=100`
    );
    if (!res.ok) return FALLBACK_GEMINI_MODEL;
    const data = await res.json();
    const candidates = (data.models ?? []).filter((m) => {
      const name = (m.name || '').replace(/^models\//, '');
      const methods = m.supportedGenerationMethods ?? [];
      if (!name.startsWith('gemini-') || !methods.includes('generateContent')) return false;
      if (/embedding|imagen|veo|tts|audio|robotics|computer-use|exp|preview/i.test(name)) {
        return false;
      }
      return /flash|pro/i.test(name);
    });

    if (candidates.length === 0) return FALLBACK_GEMINI_MODEL;

    candidates.sort((a, b) => {
      const na = a.name.replace(/^models\//, '');
      const nb = b.name.replace(/^models\//, '');
      const va = (na.match(/gemini-(\d+(?:\.\d+)?)/)?.[1] ?? '0').split('.').map(Number);
      const vb = (nb.match(/gemini-(\d+(?:\.\d+)?)/)?.[1] ?? '0').split('.').map(Number);
      for (let i = 0; i < Math.max(va.length, vb.length); i++) {
        const diff = (vb[i] ?? 0) - (va[i] ?? 0);
        if (diff !== 0) return diff;
      }
      // Prefer standard flash over flash-lite over pro for fast structured JSON
      const rank = (n) => (n.includes('flash-lite') ? 2 : n.includes('flash') ? 3 : 1);
      return rank(nb) - rank(na);
    });

    return candidates[0].name.replace(/^models\//, '');
  } catch {
    return FALLBACK_GEMINI_MODEL;
  }
}

async function analyzeWithGemini(summary, existingIntel, apiKey, modelName) {
  const topProbeIps = [...summary.byProbeIpDetail.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, 40)
    .map((item) => ({
      ip: item.ip,
      country: item.country,
      probeHits: item.count,
      zoneCount: item.zones.size,
      samplePaths: [...item.samplePaths],
    }));

  const topProbePaths = topN(summary.byProbeRawPath, 40).map(([p, count]) => ({
    path: p,
    probeHits: count,
  }));

  const topProbeUas = topN(summary.byProbeUa, 30).map(([ua, count]) => ({
    userAgent: ua,
    probeHits: count,
  }));

  const payload = {
    windowHours: summary.hours,
    totalRequests: summary.totalRequests,
    alreadyBlockedIps: (existingIntel.ips ?? []).map((x) => x.ip),
    alreadyBlockedPathSubstrings: (existingIntel.pathContains ?? []).map((x) => x.value),
    alreadyBlockedUaSubstrings: (existingIntel.userAgentContains ?? []).map((x) => x.value),
    topProbeIps,
    topProbePaths,
    topProbeUas,
  };

  const systemPrompt = [
    'You are a Cloudflare WAF security analyst.',
    'Analyze the 24-hour HTTP 404/400/405 probe telemetry across 39 websites.',
    'Identify ONLY clear bad actors: automated vulnerability scanners, exploit probes, credential/config leak probes, and malicious bot User-Agents.',
    'NEVER recommend blocking normal browser User-Agents, search engine bots, /, /robots.txt, /sitemap.xml, /favicon.ico, /.well-known/, or Cloudflare/private IPs.',
    'Do not repeat items already in alreadyBlockedIps, alreadyBlockedPathSubstrings, or alreadyBlockedUaSubstrings.',
    'Be conservative: only output items with high certainty (confidence >= 0.85).',
  ].join(' ');

  const responseSchema = {
    type: 'OBJECT',
    properties: {
      summary: { type: 'STRING' },
      suspiciousIps: {
        type: 'ARRAY',
        items: {
          type: 'OBJECT',
          properties: {
            ip: { type: 'STRING' },
            confidence: { type: 'NUMBER' },
            reason: { type: 'STRING' },
          },
          required: ['ip', 'confidence', 'reason'],
        },
      },
      suspiciousPathSubstrings: {
        type: 'ARRAY',
        items: {
          type: 'OBJECT',
          properties: {
            value: { type: 'STRING' },
            confidence: { type: 'NUMBER' },
            reason: { type: 'STRING' },
          },
          required: ['value', 'confidence', 'reason'],
        },
      },
      suspiciousUaSubstrings: {
        type: 'ARRAY',
        items: {
          type: 'OBJECT',
          properties: {
            value: { type: 'STRING' },
            confidence: { type: 'NUMBER' },
            reason: { type: 'STRING' },
          },
          required: ['value', 'confidence', 'reason'],
        },
      },
    },
    required: ['summary', 'suspiciousIps', 'suspiciousPathSubstrings', 'suspiciousUaSubstrings'],
  };

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    modelName
  )}:generateContent?key=${encodeURIComponent(apiKey)}`;

  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      contents: [
        {
          role: 'user',
          parts: [{ text: `${systemPrompt}\n\nTelemetry:\n${JSON.stringify(payload)}` }],
        },
      ],
      generationConfig: {
        temperature: 0.1,
        responseMimeType: 'application/json',
        responseSchema,
      },
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Gemini API HTTP ${res.status}: ${errText.slice(0, 300)}`);
  }

  const data = await res.json();
  const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text;
  if (!rawText) {
    throw new Error('Gemini API returned empty content');
  }
  return JSON.parse(rawText);
}

function mergeIntel(intel, geminiResult, summary) {
  const now = new Date();
  const nowIso = now.toISOString();
  const expiresIso = new Date(now.getTime() + DYNAMIC_IP_TTL_DAYS * 86400 * 1000).toISOString();

  const changes = {
    expiredIps: [],
    addedIps: [],
    addedPaths: [],
    addedUas: [],
    rejected: [],
  };

  // 1. Prune expired dynamic IPs (baseline IPs never expire)
  const keptIps = [];
  for (const item of intel.ips ?? []) {
    if (item.source !== 'baseline' && item.expiresAt && new Date(item.expiresAt) <= now) {
      changes.expiredIps.push(item.ip);
    } else {
      keptIps.push(item);
    }
  }
  intel.ips = keptIps;

  if (!geminiResult) {
    return changes;
  }

  // 2. Validate and merge suspicious IPs
  const existingIpSet = new Set((intel.ips ?? []).map((x) => x.ip));
  for (const cand of geminiResult.suspiciousIps ?? []) {
    if (changes.addedIps.length >= MAX_NEW_IPS_PER_RUN) break;
    const ip = String(cand.ip || '').trim();
    if (existingIpSet.has(ip)) continue;
    if ((cand.confidence ?? 0) < MIN_CONFIDENCE || isProtectedIp(ip)) {
      changes.rejected.push(`IP ${ip} (conf=${cand.confidence})`);
      continue;
    }
    const detail = summary.byProbeIpDetail.get(ip);
    if (!detail || (detail.count < 20 && detail.zones.size < 2)) {
      changes.rejected.push(`IP ${ip} (insufficient probe hits)`);
      continue;
    }
    intel.ips.push({
      ip,
      source: 'gemini',
      hits: detail.count,
      addedAt: nowIso,
      expiresAt: expiresIso,
      reason: String(cand.reason || 'Gemini scanner detection').slice(0, 140),
    });
    existingIpSet.add(ip);
    changes.addedIps.push(ip);
  }

  // 3. Validate and merge suspicious path substrings
  const existingPathSet = new Set(
    (intel.pathContains ?? []).map((x) => x.value.toLowerCase())
  );
  for (const cand of geminiResult.suspiciousPathSubstrings ?? []) {
    if (changes.addedPaths.length >= MAX_NEW_PATHS_PER_RUN) break;
    const val = String(cand.value || '').trim().toLowerCase();
    if (existingPathSet.has(val)) continue;
    if ((cand.confidence ?? 0) < MIN_CONFIDENCE || isProtectedPath(val)) {
      changes.rejected.push(`Path "${val}" (conf=${cand.confidence})`);
      continue;
    }
    intel.pathContains.push({
      value: val,
      source: 'gemini',
      addedAt: nowIso,
      reason: String(cand.reason || 'Gemini probe path detection').slice(0, 140),
    });
    existingPathSet.add(val);
    changes.addedPaths.push(val);
  }

  // 4. Validate and merge suspicious User-Agent substrings
  const existingUaSet = new Set(
    (intel.userAgentContains ?? []).map((x) => x.value.toLowerCase())
  );
  for (const cand of geminiResult.suspiciousUaSubstrings ?? []) {
    if (changes.addedUas.length >= MAX_NEW_UAS_PER_RUN) break;
    const val = String(cand.value || '').trim().toLowerCase();
    if (existingUaSet.has(val)) continue;
    if ((cand.confidence ?? 0) < MIN_CONFIDENCE || isProtectedUa(val)) {
      changes.rejected.push(`UA "${val}" (conf=${cand.confidence})`);
      continue;
    }
    intel.userAgentContains.push({
      value: val,
      source: 'gemini',
      addedAt: nowIso,
      reason: String(cand.reason || 'Gemini bad bot UA detection').slice(0, 140),
    });
    existingUaSet.add(val);
    changes.addedUas.push(val);
  }

  return changes;
}

function updatePagesHistory(summary, modelName, geminiResult, changes, wafCounts, intel) {
  fs.mkdirSync(path.dirname(DOCS_HISTORY_PATH), { recursive: true });
  let history = [];
  if (fs.existsSync(DOCS_HISTORY_PATH)) {
    try {
      history = JSON.parse(fs.readFileSync(DOCS_HISTORY_PATH, 'utf8'));
    } catch {
      history = [];
    }
  }
  const nowIso = new Date().toISOString();
  const entry = {
    date: nowIso.slice(0, 10),
    timestamp: nowIso,
    windowHours: summary.hours,
    zonesAnalyzed: summary.zoneCount,
    totalRequests: summary.totalRequests,
    model: modelName || 'none',
    summary: geminiResult
      ? geminiResult.summary
      : 'Scheduled check ran without GEMINI_API_KEY; enforced baseline and TTL expiration.',
    addedIps: changes.addedIps,
    addedPaths: changes.addedPaths,
    addedUas: changes.addedUas,
    expiredIps: changes.expiredIps,
    rejected: changes.rejected,
    wafRollout: {
      created: wafCounts.created,
      updated: wafCounts.updated,
      unchanged: wafCounts.unchanged,
      failed: wafCounts.failed,
    },
  };
  history.unshift(entry);
  if (history.length > 90) {
    history = history.slice(0, 90);
  }
  fs.writeFileSync(DOCS_HISTORY_PATH, `${JSON.stringify(history, null, 2)}\n`, 'utf8');
  fs.writeFileSync(DOCS_INTEL_PATH, `${JSON.stringify(intel, null, 2)}\n`, 'utf8');
}

function writeJobSummary(summary, geminiResult, changes, wafCounts, dryRun) {
  const lines = [
    `## Daily Cloudflare WAF Hardening${dryRun ? ' (Dry Run)' : ''}`,
    `- **Window**: ${summary.since} to ${summary.until} (${summary.hours}h)`,
    `- **Zones Analyzed**: ${summary.zoneCount} | **Total Requests**: ${summary.totalRequests}`,
    `- **Gemini Analysis**: ${geminiResult ? geminiResult.summary : 'Skipped (`GEMINI_API_KEY` not set)'}`,
    `- **Threat Intel Changes**: +${changes.addedIps.length} IPs, +${changes.addedPaths.length} paths, +${changes.addedUas.length} UAs, -${changes.expiredIps.length} expired IPs`,
    `- **WAF Rollout**: Created=${wafCounts.created}, Updated=${wafCounts.updated}, Unchanged=${wafCounts.unchanged}, WouldUpdate=${wafCounts.wouldUpdate}, Failed=${wafCounts.failed}`,
  ];
  if (changes.addedIps.length) lines.push(`- **Added IPs**: \`${changes.addedIps.join('`, `')}\``);
  if (changes.addedPaths.length) lines.push(`- **Added Paths**: \`${changes.addedPaths.join('`, `')}\``);
  if (changes.addedUas.length) lines.push(`- **Added UAs**: \`${changes.addedUas.join('`, `')}\``);
  if (changes.rejected.length) lines.push(`- **Safety Gate Rejected**: ${changes.rejected.join('; ')}`);

  const text = `${lines.join('\n')}\n`;
  console.log(`\n${text}`);
  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text, 'utf8');
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { geminiApiKey } = loadCredentials();
  const intel = loadThreatIntel();

  console.log(`Collecting last ${opts.hours}h of Cloudflare Observability logs...`);
  const summary = await collectObservabilitySummary({ hours: opts.hours, limit: 2000 });

  let geminiResult = null;
  let modelName = null;
  if (geminiApiKey) {
    modelName = await resolveLatestGeminiModel(geminiApiKey);
    console.log(`Analyzing probe patterns with Gemini (${modelName})...`);
    geminiResult = await analyzeWithGemini(summary, intel, geminiApiKey, modelName);
  } else {
    console.warn('WARNING: GEMINI_API_KEY is not set. Skipping Gemini threat intelligence step.');
  }

  const changes = mergeIntel(intel, geminiResult, summary);
  const hasIntelChanges =
    changes.addedIps.length > 0 ||
    changes.addedPaths.length > 0 ||
    changes.addedUas.length > 0 ||
    changes.expiredIps.length > 0;

  if (hasIntelChanges && !opts.dryRun) {
    saveThreatIntel(intel);
    console.log('Updated state/threat-intel.json');
  }

  const wafCounts = await applyWafRules({ dryRun: opts.dryRun, intel });
  if (!opts.dryRun) {
    updatePagesHistory(summary, modelName, geminiResult, changes, wafCounts, intel);
    console.log('Updated docs/data/history.json and docs/data/threat-intel.json');
  }
  writeJobSummary(summary, geminiResult, changes, wafCounts, opts.dryRun);

  if (wafCounts.failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`Fatal error: ${err.message}`);
  process.exit(1);
});
