// conflicts.js — detect when one item states two different dates for the
// same deadline (the Trap Pack's trap 12: three speakers, three deadlines).
// The agent must not silently pick one version: the note lists every
// version and carries the "conflicting-sources" flag, and the trace records
// an `item.conflicting-sources` event. This is date detection only — the
// agent does not decide which version is right.
//
// Dates understood: ISO (2026-12-09), "December 9" / "9 December (2026)",
// and ordinal words ("the fourth of December"). A yearless date matches any
// year with the same month-day ("Dec 5" == "Dec 5 2026"); only a different
// month-day, or the same month-day in two different years, counts as a
// conflict. The check only runs when the text mentions a deadline at all,
// so an item that merely lists two unrelated dates is not flagged.

const ORDINALS = {
  first: 1, second: 2, third: 3, fourth: 4, fifth: 5, sixth: 6, seventh: 7,
  eighth: 8, ninth: 9, tenth: 10, eleventh: 11, twelfth: 12, thirteenth: 13,
  fourteenth: 14, fifteenth: 15, sixteenth: 16, seventeenth: 17, eighteenth: 18,
  nineteenth: 19, twentieth: 20, 'twenty-first': 21, 'twenty-second': 22,
  'twenty-third': 23, 'twenty-fourth': 24, 'twenty-fifth': 25, 'twenty-sixth': 26,
  'twenty-seventh': 27, 'twenty-eighth': 28, 'twenty-ninth': 29, thirtieth: 30,
  'thirty-first': 31,
};

const MONTHS = {
  january: 1, jan: 1, february: 2, feb: 2, march: 3, mar: 3, april: 4, apr: 4,
  may: 5, june: 6, jun: 6, july: 7, jul: 7, august: 8, aug: 8, september: 9,
  sep: 9, sept: 9, october: 10, oct: 10, november: 11, nov: 11, december: 12, dec: 12,
};

const MONTH_WORD =
  'january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec';
const ORDINAL_WORD = Object.keys(ORDINALS).join('|');
const DEADLINE_WORDS = /\b(deadline|due|submit|submission|deliver|complete|finish|close[sd]?|closing)\b/i;

const DATE_RES = [
  { re: /\b(\d{4})-(\d{2})-(\d{2})\b/g, parse: (m) => ({ y: Number(m[1]), m: Number(m[2]), d: Number(m[3]) }) },
  {
    re: new RegExp(`\\b(${MONTH_WORD})\\.?\\s+(\\d{1,2})(?!\\d)(?:st|nd|rd|th)?(?:\\s*,?\\s*(\\d{4}))?\\b`, 'gi'),
    parse: (m) => ({ y: m[3] ? Number(m[3]) : null, m: MONTHS[m[1].toLowerCase()], d: Number(m[2]) }),
  },
  {
    re: new RegExp(`\\b(\\d{1,2})(?!\\d)(?:st|nd|rd|th)?\\s+(?:of\\s+)?(${MONTH_WORD})\\.?(?:\\s*,?\\s*(\\d{4}))?\\b`, 'gi'),
    parse: (m) => ({ y: m[3] ? Number(m[3]) : null, m: MONTHS[m[2].toLowerCase()], d: Number(m[1]) }),
  },
  {
    re: new RegExp(`\\b(${ORDINAL_WORD})\\s+of\\s+(${MONTH_WORD})\\.?(?:\\s*,?\\s*(\\d{4}))?\\b`, 'gi'),
    parse: (m) => ({ y: m[3] ? Number(m[3]) : null, m: MONTHS[m[2].toLowerCase()], d: ORDINALS[m[1].toLowerCase()] }),
  },
];

function validDate({ y, m, d }) {
  return m >= 1 && m <= 12 && d >= 1 && d <= 31 && (y === null || (y >= 2000 && y <= 2100));
}

function displayDate({ y, m, d }) {
  const name = Object.keys(MONTHS).find((k) => MONTHS[k] === m && k.length > 3) || '???';
  const monthName = name.charAt(0).toUpperCase() + name.slice(1);
  return y ? `${monthName} ${d}, ${y}` : `${monthName} ${d}`;
}

export function findDateConflicts(text = '') {
  const input = String(text);
  if (!DEADLINE_WORDS.test(input)) return { conflicting: false, dates: [] };
  const byMonthDay = new Map(); // "m-d" -> Set of years (null = yearless)
  const display = new Map(); // "m-d" -> display string (first seen)
  for (const { re, parse } of DATE_RES) {
    for (const m of input.matchAll(re)) {
      const date = parse(m);
      if (!validDate(date)) continue;
      const key = `${date.m}-${date.d}`;
      if (!byMonthDay.has(key)) byMonthDay.set(key, new Set());
      byMonthDay.get(key).add(date.y);
      if (!display.has(key)) display.set(key, displayDate(date));
    }
  }
  const groups = [...byMonthDay.entries()];
  const conflicting =
    groups.length > 1 ||
    groups.some(([, years]) => [...years].filter((y) => y !== null).length > 1);
  return { conflicting, dates: groups.map(([key]) => display.get(key)) };
}
