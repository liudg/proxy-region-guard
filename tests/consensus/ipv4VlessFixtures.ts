import * as dgram from 'node:dgram';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as path from 'node:path';
import { NodeSnapshot } from '../../electron/clash';
import { closeServer, listen, writeVergeProfile } from './testHarness';

export interface VlessTargetRecord { atyp: number; addr: string; port: number; }
export interface Ipv4VlessTestRig {
  dnsPort: number;
  dnsQueries: Array<{ name: string; qtype: number }>;
  plainHostHeaders: string[];
  vlessTargets: VlessTargetRecord[];
  vergeDir: string;
  vlessSnap: NodeSnapshot;
  state: {
    traceReplyIp: string;
    ipv6OriginHits: number;
    onDnsQuery: ((qname: string, qtype: number) => Promise<void> | void) | null;
    onTraceRequest: (() => Promise<void> | void) | null;
  };
  cleanup: () => Promise<void>;
}

const encodeDnsName = (name: string): Buffer =>
  Buffer.concat([...name.split('.').filter(Boolean).map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'ascii')])), Buffer.from([0])]);

function buildDnsReply(query: Buffer, qname: string, qtype: number): Buffer {
  let off = 12;
  while (query[off] !== 0) off += query[off] + 1;
  const qSection = query.subarray(12, off + 5), header = Buffer.alloc(12);
  query.copy(header, 0, 0, 2);
  header.writeUInt16BE(0x8180, 2);
  header.writeUInt16BE(1, 4);
  const aaaaRec = Buffer.from([0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0x26, 0x07, 0x6b, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]);
  if (qname === 'v6only.claude.test') {
    header.writeUInt16BE(qtype === 28 ? 1 : 0, 6);
    return qtype === 28 ? Buffer.concat([header, qSection, aaaaRec]) : Buffer.concat([header, qSection]);
  }
  if (qname === 'cname.claude.test' && qtype === 1) {
    header.writeUInt16BE(2, 6);
    const target = encodeDnsName('target.claude.test');
    const cnameAns = Buffer.concat([Buffer.from([0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 120, (target.length >> 8) & 0xff, target.length & 0xff]), target]);
    const aAns = Buffer.concat([target, Buffer.from([0, 1, 0, 1, 0, 0, 0, 90, 0, 4, 198, 51, 100, 42])]);
    return Buffer.concat([header, qSection, cnameAns, aAns]);
  }
  if (qtype === 1) {
    header.writeUInt16BE(1, 6);
    return Buffer.concat([header, qSection, Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 160, 79, 104, 10])]);
  }
  if (qtype === 28) { header.writeUInt16BE(1, 6); return Buffer.concat([header, qSection, aaaaRec]); }
  header.writeUInt16BE(0, 6);
  return Buffer.concat([header, qSection]);
}

export async function createIpv4VlessTestRig(ipv4Root: string, tlsCert: string, tlsKey: string, expectedIpv4Exit: string): Promise<Ipv4VlessTestRig> {
  const state: Ipv4VlessTestRig['state'] = { traceReplyIp: expectedIpv4Exit, ipv6OriginHits: 0, onDnsQuery: null, onTraceRequest: null };
  const dnsQueries: Array<{ name: string; qtype: number }> = [], plainHostHeaders: string[] = [];
  const dnsServer = dgram.createSocket('udp4');
  dnsServer.on('message', (msg, rinfo) => {
    let off = 12;
    const labels: string[] = [];
    while (msg[off] !== 0 && off < msg.length) { labels.push(msg.subarray(off + 1, off + 1 + msg[off]).toString('ascii')); off += msg[off] + 1; }
    const qname = labels.join('.').toLowerCase(), qtype = msg.readUInt16BE(off + 1);
    dnsQueries.push({ name: qname, qtype });
    void Promise.resolve(state.onDnsQuery?.(qname, qtype)).catch(() => undefined).then(() => {
      try { dnsServer.send(buildDnsReply(msg, qname, qtype), rinfo.port, rinfo.address); } catch { /* closed */ }
    });
  });
  await new Promise<void>((resolve) => dnsServer.bind(0, '127.0.0.1', resolve));
  const dnsPort = dnsServer.address().port;

  const tlsOrigin = https.createServer({ key: tlsKey, cert: tlsCert }, (req, res) => {
    const host = String(req.headers.host || '').split(':')[0].toLowerCase();
    const pathname = new URL(req.url || '/', 'https://127.0.0.1').pathname;
    void Promise.resolve(state.onTraceRequest?.()).catch(() => undefined).then(() => {
      if (res.destroyed) return;
      if (host === 'ipwho.is' || host === 'ipinfo.io' || host === 'api.country.is' || host === 'ipapi.co') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        const rawIp = decodeURIComponent(pathname.replace(/^\/|\/json\/?$/g, ''));
        return void res.end(JSON.stringify(host === 'ipwho.is' || host === 'ipapi.co' ? { success: true, ip: rawIp, country_code: 'JP' } : { ip: rawIp, country: 'JP' }));
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(pathname === '/cdn-cgi/trace' ? `fl=1f1\nh=${req.headers.host || 'claude.ai'}\nip=${state.traceReplyIp}\nloc=JP\n` : `${expectedIpv4Exit}\n`);
    });
  });

  const plainOrigin = http.createServer((req, res) => {
    plainHostHeaders.push(String(req.headers.host || ''));
    if (req.method === 'POST' && req.url === '/echo') {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c)).on('end', () => {
        const body = Buffer.concat(chunks);
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': String(body.length) });
        res.end(body);
      });
      return;
    }
    const okBody = 'plain-http-ipv4-ok';
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': String(Buffer.byteLength(okBody)) });
    res.end(okBody);
  });

  const ipv6Origin = http.createServer((_req, res) => {
    state.ipv6OriginHits++;
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ipv6-only-origin-ok');
  });

  const [tlsOriginPort, plainOriginPort, ipv6OriginPort] = await Promise.all([listen(tlsOrigin), listen(plainOrigin), listen(ipv6Origin, '::1')]);
  const vlessTargets: VlessTargetRecord[] = [], vlessSockets = new Set<net.Socket>();
  const vlessServer = net.createServer((client) => {
    vlessSockets.add(client);
    let up: net.Socket | null = null, headerLen = 0;
    const headerChunks: Buffer[] = [];
    const onHeaderData = (chunk: Buffer) => {
      try {
        headerChunks.push(chunk); headerLen += chunk.length;
        if (headerLen < 18) return;
        const buf = headerChunks.length === 1 ? headerChunks[0] : Buffer.concat(headerChunks), off = 18 + buf[17];
        if (buf.length < off + 4) return;
        const dstPort = buf.readUInt16BE(off + 1), atyp = buf[off + 3];
        const reqLen = atyp === 1 ? off + 8 : atyp === 2 ? (buf.length < off + 5 ? Infinity : off + 5 + buf[off + 4]) : atyp === 3 ? off + 20 : 0;
        if (!reqLen) return void client.destroy();
        if (buf.length < reqLen) return;

        client.pause(); client.off('data', onHeaderData);
        const addr = atyp === 1 ? [...buf.subarray(off + 4, off + 8)].join('.')
          : atyp === 2 ? buf.subarray(off + 5, off + 5 + buf[off + 4]).toString('utf8')
          : Array.from({ length: 8 }, (_, i) => buf.readUInt16BE(off + 4 + i * 2).toString(16)).join(':');
        vlessTargets.push({ atyp, addr, port: dstPort });
        const remainder = buf.subarray(reqLen), routeV6 = atyp === 3 || (atyp === 2 && addr.toLowerCase() === 'v6only.claude.test');
        const targetPort = routeV6 ? ipv6OriginPort : dstPort === 80 ? plainOriginPort : tlsOriginPort;
        const onUp = () => { client.write(Buffer.from([0, 0])); if (remainder.length) up!.write(remainder); client.pipe(up!); up!.pipe(client); };
        up = routeV6 ? net.connect({ host: '::1', port: targetPort, family: 6 }, onUp) : net.connect(targetPort, '127.0.0.1', onUp);
        up.on('error', () => client.destroy());
      } catch { client.destroy(); }
    };
    client.on('data', onHeaderData).on('error', () => up?.destroy()).once('close', () => {
      client.off('data', onHeaderData); up?.destroy(); vlessSockets.delete(client);
    });
  });
  const vlessPort = await listen(vlessServer);

  const vergeDir = path.join(ipv4Root, 'verge');
  const cat = writeVergeProfile(vergeDir, 'vless-prof', 'VLESS IPv4 测试订阅', 'vless.yaml', {
    proxies: [{ name: '双栈VLESS测试节点', type: 'vless', server: '127.0.0.1', port: vlessPort, uuid: '11111111-1111-1111-1111-111111111111', tls: false }],
  });
  const vlessSnap = cat.capture('vless-prof', '双栈VLESS测试节点');

  const cleanup = async () => {
    for (const sock of vlessSockets) sock.destroy();
    await Promise.all([closeServer(vlessServer), closeServer(tlsOrigin), closeServer(plainOrigin), closeServer(ipv6Origin), new Promise<void>((r) => dnsServer.close(() => r()))]);
  };
  return { dnsPort, dnsQueries, plainHostHeaders, vlessTargets, vergeDir, vlessSnap, state, cleanup };
}
