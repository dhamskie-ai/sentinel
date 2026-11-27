// notetaker.js — writes one structured Markdown note per archived item
// into library/, in the fixed format from the plan (§3.2).
// The filename carries a short hash of the item id: two different items
// whose titles slugify to the same first 60 characters on the same day
// must never overwrite each other's note.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { atomicWrite } from './state.js';

export function slugify(title) {
  return title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60) || 'untitled';
}

export function notePathFor(root, item, date = new Date()) {
  const day = date.toISOString().slice(0, 10);
  const idHash = createHash('sha256').update(String(item.id || ''), 'utf8').digest('hex').slice(0, 8);
  return join(root, 'library', `${day}-${slugify(item.title)}-${idHash}.md`);
}

export function renderNote(item, score, runId) {
  const date = (item.archivedAt || item.fetchedAt || '').slice(0, 10);
  const firewallLine =
    item.firewall?.verdict === 'suspicious'
      ? `\n- **Firewall:** suspicious — flags: ${(item.firewall.flags || []).join(', ')} (see trace)`
      : '';
  const conflictsLine =
    item.conflicts?.length > 0
      ? `\n- **Perbedaan sumber (conflicting-sources):** item ini menyebut beberapa tanggal berbeda untuk tenggat yang sama: ${item.conflicts.join('; ')} — cek sumber aslinya, jangan pakai satu versi saja.`
      : '';
  const conflictsSection =
    item.conflicts?.length > 0
      ? `\n## Perbedaan sumber\n${item.conflicts.map((d) => `- ${d}`).join('\n')}\n\nTenggat di atas berasal dari sumber yang bertentangan dalam item yang sama. Agen tidak memilih satu versi — verifikasi ke sumber aslinya sebelum memakai tanggal mana pun.\n`
      : '';
  return `# ${item.title}

- **Sumber:** ${item.source} (+ ${item.url})
- **Terbit:** ${item.published || 'unknown'} · **Diarsipkan:** ${date}
- **Skor relevansi:** ${score.relevance}/100 — ${score.reason}
- **Topik:** ${(item.topics || []).join(', ') || '—'}
- **Run:** ${runId}${firewallLine}${conflictsLine}
${conflictsSection}
## Ringkasan
${score.summary || item.summary || '(no summary available)'}

## Kenapa relevan
- ${score.reason}

## Tindak lanjut
- [ ] ${score.followUp || 'file only'}
`;
}

export function writeNote(root, item, score, runId) {
  const path = notePathFor(root, item);
  atomicWrite(path, renderNote(item, score, runId));
  return path;
}
