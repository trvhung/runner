// Gamehot status runner: asks gamehot which servers to check, queries each with GameDig (UDP/TCP,
// which Cloudflare Workers cannot do) and posts the results back.
// Env: CRON_SECRET (same value as the Worker's secret), GAMEHOT_URL (default https://gamehot.net).
import { GameDig } from 'gamedig';
import { hyQuery, quicPing } from './quic.mjs';

const BASE = (process.env.GAMEHOT_URL || 'https://gamehot.net').replace(/\/+$/, '');
const TOKEN = process.env.CRON_SECRET;
if (!TOKEN) throw new Error('CRON_SECRET is not set');
const auth = { authorization: `Bearer ${TOKEN}` };
const CONCURRENCY = 25;
const CHUNK = 1000;

const res = await fetch(`${BASE}/api/status/targets`, { headers: auth });
if (!res.ok) throw new Error(`targets: HTTP ${res.status}`);
/** @type {{ id: number, type: string, host: string, port: number | null, queryPort: number | null }[]} */
const targets = await res.json();

async function check(t) {
  const hytale = t.type === 'hytale';
  if (hytale) {
    const hq = await hyQuery(t.host, t.port ?? 5520).catch(() => null);
    if (hq) return { id: t.id, up: true, online: hq.online, max: hq.max, map: null };
  }
  try {
    const s = await GameDig.query({
      type: t.type,
      host: t.host,
      // An owner-entered query port is exact; otherwise GameDig derives it from the game port.
      // Hytale's game port is QUIC, never the query port: GameDig asks the Nitrado Query plugin (5523).
      port: hytale ? (t.queryPort ?? 5523) : (t.queryPort ?? t.port ?? undefined),
      givenPortOnly: hytale || t.queryPort != null,
      socketTimeout: 3000,
      attemptTimeout: 8000,
      maxRetries: 1,
    });
    return { id: t.id, up: true, online: s.numplayers ?? s.players.length, max: s.maxplayers ?? 0, map: s.map || null };
  } catch {
    if (hytale && (await quicPing(t.host, t.port ?? 5520).catch(() => null)) !== null) {
      return { id: t.id, up: true, online: null, max: null, map: null };
    }
    return { id: t.id, up: false };
  }
}

async function checkAll(list, concurrency) {
  const out = [];
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(concurrency, list.length) }, async () => {
    while (next < list.length) out.push(await check(list[next++]));
  }));
  return out;
}

// UDP answers get lost under load: servers that did not answer get a second, gentler pass.
const first = await checkAll(targets, CONCURRENCY);
const down = new Set(first.filter((r) => !r.up).map((r) => r.id));
const retried = await checkAll(targets.filter((t) => down.has(t.id)), 5);
const reports = [...first.filter((r) => r.up), ...retried];

for (let i = 0; i < reports.length; i += CHUNK) {
  const r = await fetch(`${BASE}/api/status/report`, {
    method: 'POST',
    headers: { ...auth, 'content-type': 'application/json' },
    body: JSON.stringify(reports.slice(i, i + CHUNK)),
  });
  if (!r.ok) throw new Error(`report: HTTP ${r.status} ${await r.text()}`);
}
const up = reports.filter((r) => r.up).length;
console.log(`checked ${reports.length} servers: ${up} online, ${reports.length - up} offline`);
// GameDig can leave sockets open after timeouts.
process.exit(0);
