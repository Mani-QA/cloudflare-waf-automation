import { pathToFileURL } from 'node:url';
import {
  FREE_PLAN_RULE_LIMIT,
  PHASE,
  buildManagedRulesFromIntel,
  cfRequest,
  listAllZones,
  loadCredentials,
  loadThreatIntel,
} from './lib/config.mjs';

const WRITABLE_FIELDS = [
  'id',
  'ref',
  'action',
  'action_parameters',
  'expression',
  'description',
  'enabled',
  'logging',
];

function parseArgs(argv) {
  const opts = { dryRun: false, zone: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--zone') {
      const next = argv[++i];
      if (!next) {
        throw new Error('--zone requires a zone name or ID');
      }
      opts.zone = next;
    } else if (arg.startsWith('--zone=')) {
      opts.zone = arg.slice('--zone='.length);
    } else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node apply-waf-rules.mjs [--dry-run] [--zone <name-or-id>]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function pickWritableRule(rule) {
  const clean = {};
  for (const field of WRITABLE_FIELDS) {
    if (rule[field] !== undefined) {
      clean[field] = rule[field];
    }
  }
  return clean;
}

function findMatchingManagedIndex(rule, managedRules) {
  return managedRules.findIndex(
    (m) =>
      (rule.ref && rule.ref === m.ref) ||
      (rule.description && rule.description === m.description)
  );
}

function buildMergedRules(existingRules, managedRules) {
  const preserved = [];
  const matchedExisting = new Map();

  for (const rule of existingRules) {
    const idx = findMatchingManagedIndex(rule, managedRules);
    if (idx === -1) {
      preserved.push(pickWritableRule(rule));
    } else if (!matchedExisting.has(idx)) {
      matchedExisting.set(idx, rule);
    }
  }

  const upsertedManaged = managedRules.map((managed, idx) => {
    const existing = matchedExisting.get(idx);
    // Cloudflare rejects changing `ref` on an existing rule `id`, so only keep
    // `id` when `ref` already matches; otherwise replace with our managed `ref`.
    const keepId = existing?.id && existing?.ref === managed.ref;
    return {
      ...(keepId ? { id: existing.id } : {}),
      ref: managed.ref,
      action: managed.action,
      expression: managed.expression,
      description: managed.description,
      enabled: managed.enabled,
    };
  });

  return [...preserved, ...upsertedManaged];
}

function rulesEqual(existingRules, mergedRules) {
  if (existingRules.length !== mergedRules.length) return false;
  for (let i = 0; i < mergedRules.length; i++) {
    const a = existingRules[i];
    const b = mergedRules[i];
    if (
      (a.ref ?? null) !== (b.ref ?? null) ||
      (a.description ?? '') !== (b.description ?? '') ||
      a.action !== b.action ||
      a.expression !== b.expression ||
      Boolean(a.enabled) !== Boolean(b.enabled)
    ) {
      return false;
    }
  }
  return true;
}

export async function applyWafRules({ dryRun = false, zoneFilter = null, intel = null } = {}) {
  const { accountId, token } = loadCredentials();
  const threatIntel = intel ?? loadThreatIntel();
  const managedRules = buildManagedRulesFromIntel(threatIntel);

  let zones = await listAllZones(accountId, token);
  if (zoneFilter) {
    const needle = zoneFilter.toLowerCase();
    zones = zones.filter(
      (z) => z.id.toLowerCase() === needle || z.name.toLowerCase() === needle
    );
    if (zones.length === 0) {
      throw new Error(`No zone found matching "${zoneFilter}"`);
    }
  }

  console.log(
    `Processing ${zones.length} zone(s)${dryRun ? ' [DRY RUN]' : ''}...`
  );

  const counts = {
    total: zones.length,
    created: 0,
    updated: 0,
    unchanged: 0,
    wouldUpdate: 0,
    failed: 0,
  };

  for (const zone of zones) {
    try {
      const getRes = await cfRequest(
        `/zones/${zone.id}/rulesets/phases/${PHASE}/entrypoint`,
        token,
        { allow404: true }
      );
      const hadEntrypoint = !getRes.notFound;
      const existingRules = hadEntrypoint ? (getRes.data?.result?.rules ?? []) : [];
      const mergedRules = buildMergedRules(existingRules, managedRules);

      if (zone.plan?.name?.includes('Free') && mergedRules.length > FREE_PLAN_RULE_LIMIT) {
        throw new Error(
          `Merged rule count (${mergedRules.length}) exceeds Free plan limit (${FREE_PLAN_RULE_LIMIT})`
        );
      }

      if (hadEntrypoint && rulesEqual(existingRules, mergedRules)) {
        counts.unchanged++;
        console.log(`UNCHANGED    ${zone.name} (${existingRules.length} rules)`);
        continue;
      }

      if (dryRun) {
        counts.wouldUpdate++;
        const mode = hadEntrypoint ? 'update' : 'create';
        console.log(
          `WOULD_UPDATE ${zone.name} (${mode}: ${existingRules.length} -> ${mergedRules.length} rules)`
        );
        continue;
      }

      await cfRequest(
        `/zones/${zone.id}/rulesets/phases/${PHASE}/entrypoint`,
        token,
        {
          method: 'PUT',
          body: { rules: mergedRules },
        }
      );

      if (hadEntrypoint) {
        counts.updated++;
        console.log(`UPDATED      ${zone.name} (${existingRules.length} -> ${mergedRules.length} rules)`);
      } else {
        counts.created++;
        console.log(`CREATED      ${zone.name} (${mergedRules.length} rules)`);
      }
    } catch (err) {
      counts.failed++;
      console.error(`FAILED       ${zone.name}: ${err.message}`);
    }
  }

  console.log('\nSummary:');
  console.log(`  Total:       ${counts.total}`);
  if (dryRun) {
    console.log(`  WouldUpdate: ${counts.wouldUpdate}`);
    console.log(`  Unchanged:   ${counts.unchanged}`);
  } else {
    console.log(`  Created:     ${counts.created}`);
    console.log(`  Updated:     ${counts.updated}`);
    console.log(`  Unchanged:   ${counts.unchanged}`);
  }
  console.log(`  Failed:      ${counts.failed}`);

  return counts;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const opts = parseArgs(process.argv.slice(2));
  applyWafRules({ dryRun: opts.dryRun, zoneFilter: opts.zone })
    .then((counts) => {
      if (counts.failed > 0) process.exit(1);
    })
    .catch((err) => {
      console.error(`Fatal error: ${err.message}`);
      process.exit(1);
    });
}
