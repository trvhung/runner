// Hytale players connect over QUIC (UDP 5520). Servers with the HyQuery plugin answer a player-count
// query on that same port; the rest share no count but still answer a QUIC handshake (= online).
import dgram from 'node:dgram';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';

const u8 = (n) => Buffer.from([n]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const vec8 = (b) => Buffer.concat([u8(b.length), b]);
const vec16 = (b) => Buffer.concat([u16(b.length), b]);
const ext = (type, body) => Buffer.concat([u16(type), vec16(body)]);
const vint = (n) => (n < 64 ? u8(n) : u16(0x4000 | n));

function clientHello(host, scid) {
  const pub = crypto.generateKeyPairSync('x25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const sni = /^[\d.]+$/.test(host) ? null : ext(0, vec16(Buffer.concat([u8(0), vec16(Buffer.from(host))])));
  const tp = Buffer.concat([u8(0x0f), vint(scid.length), scid, u8(0x04), vint(4), Buffer.from([0x80, 0x10, 0x00, 0x00])]);
  const exts = Buffer.concat([
    ...(sni ? [sni] : []),
    ext(0x000a, vec16(u16(0x001d))),
    ext(0x000d, vec16(Buffer.from([0x04, 0x03, 0x08, 0x04, 0x08, 0x07]))),
    ext(0x0010, vec16(vec8(Buffer.from('hytale')))),
    ext(0x002b, vec8(u16(0x0304))),
    ext(0x0033, vec16(Buffer.concat([u16(0x001d), vec16(pub)]))),
    ext(0x0039, tp),
  ]);
  const body = Buffer.concat([u16(0x0303), crypto.randomBytes(32), u8(0), vec16(u16(0x1301)), vec8(u8(0)), vec16(exts)]);
  return Buffer.concat([u8(1), Buffer.from([0, body.length >> 8, body.length & 0xff]), body]);
}

// Sends a real QUIC v1 Initial (RFC 9001 §5). Any long-header reply addressed to our connection id = a QUIC server is listening.
export async function quicPing(host, port = 5520, timeout = 3000) {
  const { address, family } = await dns.lookup(host);
  const dcid = crypto.randomBytes(8), scid = crypto.randomBytes(8);
  // HKDF-Extract with the QUIC v1 initial salt
  const prk = crypto.createHmac('sha256', Buffer.from('38762cf7f55934b34d179ae6a4c80cadccbb7f0a', 'hex')).update(dcid).digest();
  const secret = expandLabelPrk(prk, 'client in', 32);
  const key = expandLabelPrk(secret, 'quic key', 16), iv = expandLabelPrk(secret, 'quic iv', 12), hp = expandLabelPrk(secret, 'quic hp', 16);

  const ch = clientHello(host, scid);
  const frame = Buffer.concat([u8(0x06), vint(0), vint(ch.length), ch]);
  const headerLen = 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2 + 4;
  const payload = Buffer.concat([frame, Buffer.alloc(Math.max(0, 1200 - headerLen - 16 - frame.length))]);
  const header = Buffer.concat([u8(0xc3), Buffer.from([0, 0, 0, 1]), vec8(dcid), vec8(scid), vint(0), u16(0x4000 | (4 + payload.length + 16)), Buffer.alloc(4)]);
  const c = crypto.createCipheriv('aes-128-gcm', key, iv); c.setAAD(header);
  const enc = Buffer.concat([c.update(payload), c.final(), c.getAuthTag()]);
  const pnOff = header.length - 4;
  const e = crypto.createCipheriv('aes-128-ecb', hp, null); e.setAutoPadding(false);
  const mask = e.update(enc.subarray(0, 16));
  header[0] ^= mask[0] & 0x0f;
  for (let i = 0; i < 4; i++) header[pnOff + i] ^= mask[1 + i];
  const pkt = Buffer.concat([header, enc]);

  const sock = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
  const t0 = Date.now();
  try {
    return await new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), timeout);
      sock.on('message', (msg) => {
        if (msg.length > 6 + scid.length && (msg[0] & 0x80) && msg[5] === scid.length && msg.subarray(6, 6 + scid.length).equals(scid)) { clearTimeout(timer); resolve(Date.now() - t0); }
      });
      sock.on('error', () => { clearTimeout(timer); resolve(null); });
      sock.send(pkt, port, address);
    });
  } finally { sock.close(); }
}
// HKDF-Expand-Label (RFC 8446 §7.1)
function expandLabelPrk(prk, label, len) {
  const info = Buffer.concat([u16(len), vec8(Buffer.from('tls13 ' + label)), u8(0)]);
  let t = Buffer.alloc(0), out = Buffer.alloc(0);
  for (let i = 1; out.length < len; i++) { t = crypto.createHmac('sha256', prk).update(Buffer.concat([t, info, u8(i)])).digest(); out = Buffer.concat([out, t]); }
  return out.subarray(0, len);
}
// HyQuery v1 basic query (github.com/Hyvote/hyquery): "HYQUERY\0" + 0x00 -> "HYREPLY\0", type,
// name and MOTD (uint16 LE length + UTF-8), then online and max players (uint32 LE).
export async function hyQuery(host, port = 5520, timeout = 3000) {
  const { address, family } = await dns.lookup(host);
  const sock = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
  try {
    return await new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), timeout);
      sock.on('message', (m) => {
        if (m.length < 9 || m.toString('latin1', 0, 8) !== 'HYREPLY\0') return;
        clearTimeout(timer);
        try {
          let o = 9;
          o += 2 + m.readUInt16LE(o); // server name
          o += 2 + m.readUInt16LE(o); // MOTD
          resolve({ online: m.readUInt32LE(o), max: m.readUInt32LE(o + 4) });
        } catch {
          resolve(null);
        }
      });
      sock.on('error', () => { clearTimeout(timer); resolve(null); });
      sock.send(Buffer.from('HYQUERY\0\0', 'latin1'), port, address);
    });
  } finally { sock.close(); }
}

// Self-check: node quic.mjs www.google.com 443  -> QUIC round-trip in ms (null = no answer), and the HyQuery answer
if (process.argv[1]?.endsWith('quic.mjs') && process.argv[2]) {
  const port = Number(process.argv[3] || 5520);
  console.log(process.argv[2], await quicPing(process.argv[2], port), await hyQuery(process.argv[2], port));
}
