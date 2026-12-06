import { pathToFileURL } from 'node:url';
import { listAllZones, loadCredentials } from './lib/config.mjs';

const GQL_URL = 'https://api.cloudflare.com/client/v4/graphql';

function parseArgs(argv) {
  const opts = { hours: 168, limit: 2000 };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--hours' && argv[i + 1]) {
      opts.hours = Number(argv[++i]);
    } else if (argv[i] === '--limit' && argv[i + 1]) {
      opts.limit = Number(argv[++i]);
    }
  }
  return opts;
}

async function queryZoneLogs(zoneId, token, since, until, limit) {
  const query = `query($zoneTag: string!, $since: Time!, $until: Time!, $limit: Int!) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        httpRequestsAdaptiveGroups(
          limit: $limit,
          filter: { datetime_geq: $since, datetime_leq: $until },
          orderBy: [count_DESC]
        ) {
          count
          dimensions {
            clientCountryName
            clientIP
            clientRequestPath
            edgeResponseStatus
            userAgent
          }
        }
      }
    }
  }`;

  const res = await fetch(GQL_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      query,
      variables: { zoneTag: zoneId, since, until, limit },
    }),
  });
  const data = await res.json();
  if (data.errors?.length) {
    throw new Error(data.errors.map((e) => e.message).join('; '));
  }
  return data.data?.viewer?.zones?.[0]?.httpRequestsAdaptiveGroups ?? [];
}

function addCount(map, key, count) {
  map.set(key, (map.get(key) ?? 0) + count);
}

export function topN(map, n = 20) {
  return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
}

export async function collectObservabilitySummary({ hours = 24, limit = 2000 } = {}) {
  const { accountId, token } = loadCredentials();
  const zones = await listAllZones(accountId, token);

  const now = Date.now();
  const since = new Date(now - hours * 3600 * 1000).toISOString();
  const until = new Date(now).toISOString();

  const byZone = new Map();
  const byStatus = new Map();
  const byCountry = new Map();
  const byIp = new Map();
  const byPath = new Map();
  const byProbePath = new Map();
  const byProbeRawPath = new Map();
  const byProbeCountry = new Map();
  const byProbeIp = new Map();
  const byProbeIpDetail = new Map();
  const byProbeUa = new Map();
  const byBlockedPath = new Map();
  const byBlockedCountry = new Map();

  let totalRequests = 0;

  for (const zone of zones) {
    try {
      const rows = await queryZoneLogs(zone.id, token, since, until, limit);
      let zoneTotal = 0;
      let zone403 = 0;
      let zone404 = 0;
      let zoneOther4xx5xx = 0;

      for (const row of rows) {
        const count = row.count ?? 0;
        const d = row.dimensions ?? {};
        const status = d.edgeResponseStatus ?? 0;
        const country = d.clientCountryName || 'UNKNOWN';
        const ip = d.clientIP || 'UNKNOWN';
        const reqPath = d.clientRequestPath || '/';
        const ua = d.userAgent || '<EMPTY>';

        totalRequests += count;
        zoneTotal += count;

        addCount(byStatus, String(status), count);
        addCount(byCountry, country, count);
        addCount(byIp, `${ip} (${country})`, count);
        addCount(byPath, reqPath, count);

        if (status === 403) {
          zone403 += count;
          addCount(byBlockedPath, reqPath, count);
          addCount(byBlockedCountry, country, count);
        } else if (status === 404 || status === 400 || status === 405 || status === 410 || status === 444) {
          if (status === 404) zone404 += count;
          else zoneOther4xx5xx += count;
          addCount(byProbePath, `${reqPath} [${status}]`, count);
          addCount(byProbeRawPath, reqPath, count);
          addCount(byProbeCountry, country, count);
          addCount(byProbeIp, `${ip} (${country})`, count);
          addCount(byProbeUa, ua, count);

          if (!byProbeIpDetail.has(ip)) {
            byProbeIpDetail.set(ip, { ip, country, count: 0, zones: new Set(), samplePaths: new Set() });
          }
          const detail = byProbeIpDetail.get(ip);
          detail.count += count;
          detail.zones.add(zone.name);
          if (detail.samplePaths.size < 5) detail.samplePaths.add(reqPath);
        } else if (status >= 500) {
          zoneOther4xx5xx += count;
        }
      }

      byZone.set(zone.name, {
        total: zoneTotal,
        s403: zone403,
        s404: zone404,
        sErr: zoneOther4xx5xx,
      });
    } catch (err) {
      console.error(`Error querying ${zone.name}: ${err.message}`);
    }
  }

  return {
    since,
    until,
    hours,
    zoneCount: zones.length,
    totalRequests,
    byZone,
    byStatus,
    byCountry,
    byProbeCountry,
    byProbeIp,
    byProbeIpDetail,
    byProbePath,
    byProbeRawPath,
    byProbeUa,
    byBlockedPath,
    byBlockedCountry,
  };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const opts = parseArgs(process.argv.slice(2));
  collectObservabilitySummary(opts)
    .then((summary) => {
      console.log(
        `Analyzed ${summary.zoneCount} zones from ${summary.since} to ${summary.until} (${summary.hours}h)...\n`
      );
      console.log(`=== TOTAL REQUESTS ANALYZED: ${summary.totalRequests} ===\n`);

      console.log('--- 1. BY ZONE (Top 25 by traffic) ---');
      const sortedZones = [...summary.byZone.entries()]
        .sort((a, b) => b[1].total - a[1].total)
        .slice(0, 25);
      for (const [name, s] of sortedZones) {
        console.log(
          `${name.padEnd(22)} total=${String(s.total).padStart(7)} | 403=${String(s.s403).padStart(6)} | 404=${String(s.s404).padStart(6)} | other4xx/5xx=${s.sErr}`
        );
      }

      console.log('\n--- 2. BY EDGE STATUS CODE ---');
      for (const [k, v] of topN(summary.byStatus, 20)) {
        console.log(`HTTP ${k.padEnd(5)} : ${v}`);
      }

      console.log('\n--- 3. TOP COUNTRIES (All traffic) ---');
      for (const [k, v] of topN(summary.byCountry, 25)) {
        console.log(`${k.padEnd(8)} : ${v}`);
      }

      console.log('\n--- 4. TOP COUNTRIES (404 / 400 / 405 probes) ---');
      for (const [k, v] of topN(summary.byProbeCountry, 25)) {
        console.log(`${k.padEnd(8)} : ${v}`);
      }

      console.log('\n--- 5. TOP IPs (404 / 400 / 405 probes) ---');
      for (const [k, v] of topN(summary.byProbeIp, 25)) {
        console.log(`${k.padEnd(26)} : ${v}`);
      }

      console.log('\n--- 6. TOP PROBE PATHS (404 / 400 / 405) ---');
      for (const [k, v] of topN(summary.byProbePath, 50)) {
        console.log(`${String(v).padStart(6)}  ${k}`);
      }

      console.log('\n--- 7. TOP PROBE USER-AGENTS (404 / 400 / 405) ---');
      for (const [k, v] of topN(summary.byProbeUa, 30)) {
        console.log(`${String(v).padStart(6)}  ${k.slice(0, 120)}`);
      }

      console.log('\n--- 8. TOP 403 BLOCKED PATHS ---');
      for (const [k, v] of topN(summary.byBlockedPath, 20)) {
        console.log(`${String(v).padStart(6)}  ${k}`);
      }

      console.log('\n--- 9. TOP 403 BLOCKED COUNTRIES ---');
      for (const [k, v] of topN(summary.byBlockedCountry, 20)) {
        console.log(`${k.padEnd(8)} : ${v}`);
      }
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
