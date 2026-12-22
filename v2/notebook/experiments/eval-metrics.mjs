const FILLERS = /\b(um|uh|umm|uhh|like,\s*basically|basically,\s*um)\b/gi;

const normalizeWords = (text) =>
  String(text ?? '')
    .toLowerCase()
    .replace(/['’]/g, "'")
    .replace(/[^a-z0-9'.:\-]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);

const ngrams = (str, n) => {
  const clean = str.toLowerCase().replace(/\s+/g, ' ').trim();
  const map = new Map();
  if (clean.length < n) {
    if (clean.length > 0) map.set(clean, 1);
    return map;
  }
  for (let i = 0; i <= clean.length - n; i += 1) {
    const g = clean.slice(i, i + n);
    map.set(g, (map.get(g) ?? 0) + 1);
  }
  return map;
};

export function chrF(hypothesis, reference, n = 4) {
  const h = ngrams(hypothesis, n);
  const r = ngrams(reference, n);
  let overlap = 0;
  let hTotal = 0;
  let rTotal = 0;
  for (const count of h.values()) hTotal += count;
  for (const count of r.values()) rTotal += count;
  if (hTotal === 0 || rTotal === 0) return 0;
  for (const [g, count] of h.entries()) {
    overlap += Math.min(count, r.get(g) ?? 0);
  }
  const p = overlap / hTotal;
  const rec = overlap / rTotal;
  return p + rec === 0 ? 0 : (2 * p * rec) / (p + rec);
}

export function tokenF1(hypothesis, reference) {
  const hw = normalizeWords(hypothesis);
  const rw = normalizeWords(reference);
  if (hw.length === 0 || rw.length === 0) return 0;
  const rCounts = new Map();
  for (const w of rw) rCounts.set(w, (rCounts.get(w) ?? 0) + 1);
  let overlap = 0;
  for (const w of hw) {
    const c = rCounts.get(w) ?? 0;
    if (c > 0) {
      overlap += 1;
      rCounts.set(w, c - 1);
    }
  }
  const p = overlap / hw.length;
  const rec = overlap / rw.length;
  return p + rec === 0 ? 0 : (2 * p * rec) / (p + rec);
}

export function termRecall(hypothesis, requiredTerms) {
  if (!requiredTerms || requiredTerms.length === 0) return 1;
  const hay = String(hypothesis ?? '').toLowerCase();
  let matched = 0;
  for (const spec of requiredTerms) {
    const alts = spec.split('|').map((s) => s.trim().toLowerCase());
    if (alts.some((alt) => hay.includes(alt))) matched += 1;
  }
  return matched / requiredTerms.length;
}

export function punctAndCleanScore(hypothesis, reference) {
  const h = String(hypothesis ?? '').trim();
  const r = String(reference ?? '').trim();
  if (!h) return 0;
  let score = 0;
  if (/^[A-Z0-9"']/.test(h)) score += 0.3;
  const refEnd = r.slice(-1);
  const hypEnd = h.slice(-1);
  if (refEnd === '?' || refEnd === '!') {
    if (hypEnd === refEnd) score += 0.4;
    else if (/[.?!]/.test(hypEnd)) score += 0.15;
  } else if (/[.?!]/.test(hypEnd)) {
    score += 0.4;
  }
  const fillerHits = (h.match(FILLERS) ?? []).length;
  score += fillerHits === 0 ? 0.3 : Math.max(0, 0.3 - fillerHits * 0.15);
  return Math.min(1, score);
}

export function scoreCase(hypothesis, item) {
  const c = chrF(hypothesis, item.reference);
  const f = tokenF1(hypothesis, item.reference);
  const t = termRecall(hypothesis, item.requiredTerms);
  const p = punctAndCleanScore(hypothesis, item.reference);
  const quality = Number(((0.40 * c + 0.30 * t + 0.20 * f + 0.10 * p) * 100).toFixed(2));
  return {
    chrF: Number((c * 100).toFixed(2)),
    tokenF1: Number((f * 100).toFixed(2)),
    termRecall: Number((t * 100).toFixed(2)),
    punctScore: Number((p * 100).toFixed(2)),
    quality,
  };
}

export function percentile(values, pct) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(1));
}

export function summarizeRun(name, rows) {
  const mean = (arr) => Number((arr.reduce((a, b) => a + b, 0) / Math.max(1, arr.length)).toFixed(2));
  const byCategory = {};
  for (const row of rows) {
    byCategory[row.category] ??= [];
    byCategory[row.category].push(row);
  }
  const categories = {};
  for (const [cat, items] of Object.entries(byCategory)) {
    categories[cat] = {
      count: items.length,
      quality: mean(items.map((x) => x.scores.quality)),
      chrF: mean(items.map((x) => x.scores.chrF)),
      termRecall: mean(items.map((x) => x.scores.termRecall)),
      p50TotalMs: percentile(items.map((x) => x.timings.totalMs), 50),
      p95TotalMs: percentile(items.map((x) => x.timings.totalMs), 95),
    };
  }
  return {
    name,
    at: new Date().toISOString(),
    count: rows.length,
    quality: {
      overall: mean(rows.map((x) => x.scores.quality)),
      chrF: mean(rows.map((x) => x.scores.chrF)),
      tokenF1: mean(rows.map((x) => x.scores.tokenF1)),
      termRecall: mean(rows.map((x) => x.scores.termRecall)),
      punctScore: mean(rows.map((x) => x.scores.punctScore)),
    },
    latencyMs: {
      sttP50: percentile(rows.map((x) => x.timings.sttMs), 50),
      sttP95: percentile(rows.map((x) => x.timings.sttMs), 95),
      translateP50: percentile(rows.map((x) => x.timings.translateMs), 50),
      translateP95: percentile(rows.map((x) => x.timings.translateMs), 95),
      totalP50: percentile(rows.map((x) => x.timings.totalMs), 50),
      totalP95: percentile(rows.map((x) => x.timings.totalMs), 95),
    },
    categories,
  };
}
