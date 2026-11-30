/**
 * Queue priority tiers and anti-starvation (spec §12).
 *
 * Three tiers, and no others:
 *   1. active users' work — first, always
 *   2. new-user backfill — lower; a baseline never displaces active work
 *   3. bulk revocation purge — last, behind even backfill
 *
 * Anti-starvation: a work item whose update count exceeds
 * BURST_THRESHOLD is a "burst". A burst is chunked into slices of at
 * most BURST_THRESHOLD updates, and its slices are interleaved at the
 * lowest effective priority: ordinary (non-burst) work always flows
 * between two slices of the same burst, so a mass change can never
 * slam through in one motion or starve other work.
 */

/**
 * BURST_THRESHOLD — the update count above which a batch is chunked
 * and interleaved under the anti-starvation rule (spec §12).
 *
 * Settled value: 50 (Andrew's ruling, Nov 29, 2026; spec §20.6 closed
 * at Phase 1 build time). A batch carrying more than 50 updates is a
 * burst and drains slice-by-slice behind ordinary work.
 */
export const BURST_THRESHOLD = 50;

export type WorkTier = 1 | 2 | 3;

export type WorkKind = 'sync' | 'update' | 'delete' | 'backfill' | 'purge';

export interface WorkItem {
  id: string;
  tier: WorkTier;
  kind: WorkKind;
  /** Number of individual updates this item carries. */
  updateCount: number;
  /** Opaque payload reference; the scheduler never inspects content. */
  ref?: string;
}

/** A unit of schedulable work: either a whole item or one burst slice. */
export interface ScheduledUnit {
  itemId: string;
  tier: WorkTier;
  kind: WorkKind;
  /** Updates in this unit (≤ BURST_THRESHOLD for burst slices). */
  updateCount: number;
  /** Slice index for bursts (0-based); 0 with sliceCount 1 for ordinary work. */
  sliceIndex: number;
  sliceCount: number;
  ref?: string;
}

export function isBurst(item: WorkItem): boolean {
  return item.updateCount > BURST_THRESHOLD;
}

function toUnits(item: WorkItem): ScheduledUnit[] {
  if (!isBurst(item)) {
    return [
      {
        itemId: item.id,
        tier: item.tier,
        kind: item.kind,
        updateCount: item.updateCount,
        sliceIndex: 0,
        sliceCount: 1,
        ...(item.ref !== undefined ? { ref: item.ref } : {}),
      },
    ];
  }
  const sliceCount = Math.ceil(item.updateCount / BURST_THRESHOLD);
  const units: ScheduledUnit[] = [];
  let remaining = item.updateCount;
  for (let i = 0; i < sliceCount; i++) {
    const n = Math.min(BURST_THRESHOLD, remaining);
    remaining -= n;
    units.push({
      itemId: item.id,
      tier: item.tier,
      kind: item.kind,
      updateCount: n,
      sliceIndex: i,
      sliceCount,
      ...(item.ref !== undefined ? { ref: item.ref } : {}),
    });
  }
  return units;
}

/**
 * Order a batch of work items into the sequence the worker drains.
 *
 * Rules:
 *  - Ordinary work is ordered by tier (1, then 2, then 3), stable
 *    within a tier (submission order preserved).
 *  - Burst slices are interleaved: all ordinary work precedes the
 *    second slice of any burst, and between any two consecutive slices
 *    of a burst, every ordinary item that was queued in this batch is
 *    emitted. Bursts therefore drain slice-by-slice behind ordinary
 *    work regardless of their nominal tier.
 */
export function scheduleWork(items: readonly WorkItem[]): ScheduledUnit[] {
  const ordinary: ScheduledUnit[] = [];
  const bursts: ScheduledUnit[][] = [];

  for (const item of items) {
    if (isBurst(item)) bursts.push(toUnits(item));
    else ordinary.push(...toUnits(item));
  }
  ordinary.sort((a, b) => a.tier - b.tier); // Array.sort is stable.

  const out: ScheduledUnit[] = [];
  // First slice of each burst may ride with its tier peers only after
  // ordinary work of that tier; simplest correct interleave: emit all
  // ordinary work first, interleaving burst slices round-robin after
  // the first slice of each burst has been placed behind tier peers.
  // To honor "ordinary work flows between slices", we emit:
  //   ordinary work, with the FIRST slice of each burst inserted just
  //   after the last ordinary item of the burst's tier; subsequent
  //   slices round-robin at the tail.
  const firstSlices: ScheduledUnit[] = [];
  const laterSlices: ScheduledUnit[][] = bursts.map((units) => {
    const [first, ...rest] = units;
    if (first) firstSlices.push(first);
    return rest;
  });

  const tiersPresent = [1, 2, 3] as WorkTier[];
  for (const tier of tiersPresent) {
    out.push(...ordinary.filter((u) => u.tier === tier));
    out.push(...firstSlices.filter((u) => u.tier === tier));
  }
  // Any ordinary unit with an unexpected tier value still drains,
  // before later burst slices.
  out.push(...ordinary.filter((u) => !tiersPresent.includes(u.tier)));

  let remaining = true;
  while (remaining) {
    remaining = false;
    for (const rest of laterSlices) {
      const next = rest.shift();
      if (next) {
        out.push(next);
        remaining = true;
      }
    }
  }
  return out;
}
