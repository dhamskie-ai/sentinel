// briefer.js — compiles the weekly reading brief from this week's
// archived notes (library/index.json). The brief is built ONLY from notes
// that already passed firewall + dedupe + scoring — never from raw source
// text — so an injection that slipped through early cannot enter the brief
// without passing three gates first.
import { join } from 'node:path';
import { atomicWrite, loadJson } from './state.js';

export function isoWeek(date = new Date()) {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const day = (d.getUTCDay() + 6) % 7;
  d.setUTCDate(d.getUTCDate() - day + 3);
  const firstThursday = new Date(Date.UTC(d.getUTCFullYear(), 0, 4));
  const fday = (firstThursday.getUTCDay() + 6) % 7;
  firstThursday.setUTCDate(firstThursday.getUTCDate() - fday + 3);
  const week = 1 + Math.round((d - firstThursday) / (7 * 86400000));
  return { year: d.getUTCFullYear(), week };
}

function weekStartEnd({ year, week }) {
  const jan4 = new Date(Date.UTC(year, 0, 4));
  const fday = (jan4.getUTCDay() + 6) % 7;
  const monday = new Date(jan4);
  monday.setUTCDate(jan4.getUTCDate() - fday + (week - 1) * 7);
  const sunday = new Date(monday);
  sunday.setUTCDate(monday.getUTCDate() + 6);
  const fmt = (d) => d.toISOString().slice(0, 10);
  return { start: fmt(monday), end: fmt(sunday) };
}

export function buildBrief({ root, index, quarantinedCount = 0, date = new Date() }) {
  const { year, week } = isoWeek(date);
  const { start, end } = weekStartEnd({ year, week });
  const thisWeek = index.filter((e) => (e.archivedAt || '').slice(0, 10) >= start);
  const highlights = thisWeek.filter((e) => (e.score ?? 0) >= 70);
  const lines = [];
  lines.push(`# Reading Brief — Minggu ${week}, ${year} (${start} – ${end})`);
  lines.push('');
  lines.push(`**Dibuat:** ${date.toISOString()} · **Item baru minggu ini:** ${thisWeek.length} (${highlights.length} di antaranya skor ≥ 70)`);
  lines.push('');
  lines.push('## Sorotan (skor ≥ 70)');
  if (highlights.length === 0) lines.push('(tidak ada sorotan minggu ini)');
  highlights.forEach((e, i) => {
    lines.push(`${i + 1}. [${e.title}](${e.url || ''}) — skor ${e.score} — ${e.reason || ''}`);
  });
  lines.push('');
  lines.push('## Semua item baru');
  if (thisWeek.length === 0) lines.push('(tidak ada item baru minggu ini)');
  for (const e of thisWeek) {
    lines.push(`- ${e.title} — ${e.source} — skor ${e.score ?? '?'}`);
  }
  lines.push('');
  lines.push('## Yang dikarantina firewall');
  lines.push(`- ${quarantinedCount} item — lihat quarantine/ (alasan dicatat di trace)`);
  lines.push('');
  lines.push('## Catatan agen');
  lines.push(
    'Brief ini disusun hanya dari catatan yang sudah lolos firewall, dedupe, dan scoring. ' +
      'Ringkasan ditulis agen dari sumber; klaim yang belum diverifikasi terhadap sumber aslinya tetap harus dicek manual sebelum dipakai sebagai bukti.',
  );
  lines.push('');
  const path = join(root, 'briefs', `${year}-W${String(week).padStart(2, '0')}.md`);
  atomicWrite(path, `${lines.join('\n')}\n`);
  return { path, count: thisWeek.length, highlights: highlights.length };
}
