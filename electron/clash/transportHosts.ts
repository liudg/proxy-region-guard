import * as net from 'node:net';

export interface TraceEndpoint { name: string; url: string; format: 'cf-trace' | 'plain-ip'; registrableDomain: string; }

export const BUILTIN_TRACE_ENDPOINTS: readonly TraceEndpoint[] = [
  { name: 'Cloudflare IPv4 Trace', url: 'https://ipv4.icanhazip.com/cdn-cgi/trace', format: 'cf-trace', registrableDomain: 'icanhazip.com' },
  { name: 'AWS CheckIP (IPv4)', url: 'https://checkip.amazonaws.com', format: 'plain-ip', registrableDomain: 'amazonaws.com' },
  { name: 'IPify IPv4', url: 'https://api.ipify.org', format: 'plain-ip', registrableDomain: 'ipify.org' },
  { name: 'Cloudflare Connectivity Trace', url: 'https://cp.cloudflare.com/cdn-cgi/trace', format: 'cf-trace', registrableDomain: 'cloudflare.com' },
  { name: 'IdentMe Echo', url: 'https://ident.me', format: 'plain-ip', registrableDomain: 'ident.me' },
];

export function doesHostShareDomain(rawHost: string, registrableDomain: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const domain = registrableDomain.trim().toLowerCase().replace(/\.$/, '');
  return Boolean(host && domain && net.isIP(host) === 0 && (host === domain || host.endsWith(`.${domain}`)));
}

export function selectProbeEndpointsForTransportHosts(endpoints: readonly TraceEndpoint[], transportHosts: readonly string[]): TraceEndpoint[] {
  return transportHosts.length === 0 ? [...endpoints] : endpoints.filter((ep) => !transportHosts.some((host) => doesHostShareDomain(host, ep.registrableDomain)));
}

const asObj = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null);

function addHost(raw: unknown, out: Set<string>): void {
  if (Array.isArray(raw)) return void raw.forEach((item) => addHost(item, out));
  if (typeof raw !== 'string') return;
  let host = raw.trim().toLowerCase();
  if (!host) return;
  if (host.startsWith('[') && host.includes(']')) host = host.slice(1, host.indexOf(']'));
  else { const c = host.indexOf(':'); if (c > 0 && host.indexOf(':', c + 1) === -1) host = host.slice(0, c); }
  host = host.replace(/\.$/, '');
  if (host && net.isIP(host) === 0) out.add(host);
}

function addHeadersHost(headersRaw: unknown, out: Set<string>): void {
  const hdrs = asObj(headersRaw);
  if (hdrs) for (const [k, v] of Object.entries(hdrs)) if (k.trim().toLowerCase() === 'host') addHost(v, out);
}

export function extractProxyTransportHosts(proxies: ReadonlyArray<Record<string, unknown>> | null | undefined): string[] {
  if (!proxies?.length) return [];
  const hosts = new Set<string>();
  for (const p of proxies) {
    if (!p || typeof p !== 'object') continue;
    const type = String(p.type || '').trim().toLowerCase(), netMode = String(p.network || 'tcp').trim().toLowerCase(), tls = p.tls === true;
    addHost(p.server, hosts);
    if (type === 'direct' || type === 'reject') continue;
    if (type === 'http') { addHeadersHost(p.headers, hosts); if (tls) addHost(p.sni, hosts); continue; }
    if (type === 'socks5') { if (tls) addHost(p.sni, hosts); continue; }
    if (type === 'vmess' || type === 'vless' || type === 'trojan') {
      const reality = asObj(p['reality-opts']);
      if (type === 'trojan' || tls || reality) { addHost(p.servername, hosts); addHost(p.sni, hosts); if (reality) addHost(reality.servername, hosts); }
      if (netMode === 'ws') addHeadersHost(asObj(p['ws-opts'])?.headers, hosts);
      else if (netMode === 'http') addHeadersHost(asObj(p['http-opts'])?.headers, hosts);
      else if (netMode === 'h2') addHost(asObj(p['h2-opts'])?.host, hosts);
      else if (netMode === 'grpc') addHost(p.servername, hosts);
      else if (type === 'vless' && netMode === 'xhttp') {
        const xo = asObj(p['xhttp-opts']), primaryHost = typeof xo?.host === 'string' ? xo.host.trim() : '';
        if (xo) addHost(xo.host, hosts);
        if (!primaryHost) addHost(p.servername, hosts);
        const ds = asObj(xo?.['download-settings']);
        if (ds) {
          addHost(ds.server, hosts); addHost(ds.host, hosts);
          const dsHost = typeof ds.host === 'string' ? ds.host.trim() : primaryHost;
          const dsTls = typeof ds.tls === 'boolean' ? ds.tls : tls, dsReality = asObj(ds['reality-opts']);
          if (dsTls || dsReality || !dsHost) {
            addHost(ds.servername, hosts);
            if (typeof ds.servername !== 'string' || !ds.servername.trim()) addHost(p.servername, hosts);
          }
          if (dsReality) addHost(dsReality.servername, hosts);
        }
      }
      continue;
    }
    if (type === 'ss') {
      const po = typeof p.plugin === 'string' && p.plugin.trim() ? asObj(p['plugin-opts']) : null;
      if (po) { addHost(po.host, hosts); addHost(po['tls-host'], hosts); addHost(po.sni, hosts); addHeadersHost(po.headers, hosts); }
      continue;
    }
    if (type === 'ssr') {
      const obfs = String(p.obfs || '').trim().toLowerCase();
      if (obfs === 'http_simple' || obfs === 'http_post' || obfs === 'tls1.2_ticket_auth') addHost(p['obfs-param'], hosts);
      continue;
    }
    if (type === 'snell') { addHost(asObj(p['obfs-opts'])?.host, hosts); continue; }
    addHost(p.servername, hosts);
    addHost(p.sni, hosts);
  }
  return [...hosts].sort();
}

export const extractSnapshotTransportHosts = (snapshot: { proxies: ReadonlyArray<Record<string, unknown>> } | null | undefined): string[] =>
  extractProxyTransportHosts(snapshot?.proxies);
