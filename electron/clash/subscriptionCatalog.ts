import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import { isIP } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { createContext, Script } from 'node:vm';
import * as yaml from 'js-yaml';
import { ClashProfileGroupOption } from '../../src/shared/types';

type Document = Record<string, unknown>;

export interface NodeSnapshot {
  schema: 1;
  profileUid: string;
  profileName: string;
  nodeName: string;
  proxies: Document[];
  hosts: Document;
  dns: Document;
  files: Record<string, string>;
  fingerprint: string;
}

export function dnsAddress(value: string): URL {
  if (value === 'system' || value.startsWith('dhcp://')) throw new Error('专属节点 DNS 必须配置独立上游地址，无法保存系统或 DHCP DNS 依赖');
  return isIP(value) === 6 ? new URL(`udp://[${value}]`) : new URL(value.includes('://') ? value : `udp://${value}`);
}

function isLocalDnsUrl(address: URL): boolean {
  const host = address.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return host === 'localhost' || host.endsWith('.localhost') || host === '::1' || host === '::' || host === '0.0.0.0' || host.startsWith('127.') || host.startsWith('::ffff:7f');
}

function resolverList(value: unknown): string[] {
  const list = typeof value === 'string' ? [value] : value;
  if (!Array.isArray(list) || !list.length || list.some((item) => typeof item !== 'string' || !item)) throw new Error('节点 DNS 上游必须是非空地址列表');
  return list;
}

export function independentNodeDns(source: Document, runtime: Document): Document {
  const result = structuredClone(source);
  const policy = source['proxy-server-nameserver-policy'] || (source['proxy-server-nameserver'] ? {} : source['nameserver-policy']) || {};
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new Error('节点 DNS 策略格式无效');
  const policies: Document = structuredClone(policy as Document);

  const expand = (value: unknown, seen: Set<string>): string[] =>
    resolverList(value).flatMap((resolver) => {
      const address = dnsAddress(resolver);
      if (!isLocalDnsUrl(address)) return [resolver];
      if (seen.has(resolver)) throw new Error('节点 DNS 的本地转发依赖存在循环');
      if (!['udp:', 'tcp:'].includes(address.protocol) || (address.hash && address.hash !== '#DIRECT')) {
        throw new Error(`无法展开带有加密协议或代理参数的本机 DNS ${address.host}`);
      }
      const upstream = [runtime, source].find((dns) => {
        if (typeof dns.listen !== 'string' || dns.listen.includes('://')) return false;
        const listener = dnsAddress(dns.listen);
        const tHost = address.hostname === 'localhost' ? '127.0.0.1' : address.hostname;
        const lHost = listener.hostname === 'localhost' ? '127.0.0.1' : listener.hostname;
        const matchAddr = lHost === tHost || (lHost === '0.0.0.0' && isIP(tHost) === 4) || (lHost === '[::]' && isIP(tHost.replace(/^\[|\]$/g, '')) === 6);
        return matchAddr && (listener.port || '53') === (address.port || '53');
      });
      if (!upstream?.nameserver) throw new Error(`无法确定本机 DNS ${address.host} 的独立上游，请在订阅中配置明确的 DNS 上游`);
      if (upstream.fallback || upstream['respect-rules']) throw new Error('本机 DNS 使用动态分流策略，请为专属节点明确配置 proxy-server-nameserver');
      const next = new Set(seen).add(resolver), inh = upstream['nameserver-policy'];
      if (inh && typeof inh === 'object' && !Array.isArray(inh)) {
        for (const [domain, servers] of Object.entries(inh)) if (!(domain in policies)) policies[domain] = expand(servers, next);
      }
      return expand(upstream.nameserver, next);
    });

  result['proxy-server-nameserver'] = expand(source['proxy-server-nameserver'] || source.nameserver || ['https://223.5.5.5/dns-query'], new Set());
  for (const domain of Object.keys(policies)) policies[domain] = expand(policies[domain], new Set());
  result['proxy-server-nameserver-policy'] = policies;
  return result;
}

export function dnsProxyReferences(dns: Document, names: ReadonlySet<string>): string[] {
  const refs = new Set<string>();
  const collect = (v: unknown): void => {
    if (Array.isArray(v)) return void v.forEach(collect);
    if (v && typeof v === 'object') return void Object.values(v).forEach(collect);
    if (typeof v !== 'string') return;
    const addr = dnsAddress(v), exact = decodeURIComponent(addr.hash.slice(1));
    if (names.has(exact)) return void refs.add(exact);
    for (const [name] of new URLSearchParams(addr.hash.slice(1))) if (names.has(name)) refs.add(name);
  };
  collect(dns['proxy-server-nameserver']);
  collect(dns['proxy-server-nameserver-policy']);
  return [...refs];
}

export function readYaml(file: string, allowEmpty = false): Document {
  const value = yaml.load(fs.readFileSync(file, 'utf8'));
  if (allowEmpty && (value === null || value === undefined)) return {};
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`配置必须是 YAML 对象：${path.basename(file)}`);
  return value as Document;
}

export function findVergeDirectory(): string | null {
  const roaming = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  return [
    path.join(roaming, 'io.github.clash-verge-rev.clash-verge-rev'),
    path.join(roaming, 'clash-verge'),
    path.join(local, 'io.github.clash-verge-rev.clash-verge-rev'),
  ].find((dir) => fs.existsSync(path.join(dir, 'profiles.yaml'))) || null;
}

const asObj = (v: unknown): Document => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Document) : {});

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, canonical(v)]));
  return value;
}

function mergeDocument(base: Document, extra: Document): Document {
  const result = structuredClone(base);
  for (const [key, value] of Object.entries(extra)) {
    if (key.startsWith('prepend-') || key.startsWith('append-')) {
      const field = key.slice(key.indexOf('-') + 1);
      if (!Array.isArray(value)) throw new Error(`扩展配置 ${key} 必须是列表`);
      const cur = Array.isArray(result[field]) ? (result[field] as unknown[]) : [];
      result[field] = key.startsWith('prepend-') ? [...value, ...cur] : [...cur, ...value];
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      result[key] = mergeDocument(asObj(result[key]), value as Document);
    } else result[key] = structuredClone(value);
  }
  return result;
}

export function snapshotFingerprint(value: Omit<NodeSnapshot, 'fingerprint'>): string {
  return createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');
}

const NON_SELECTABLE_TYPES = new Set(['direct', 'reject', 'reject-drop', 'pass', 'dns', 'compatible']);
const RESOURCE_KEYS = new Set(['certificate', 'private-key', 'ca', 'ca-cert', 'client-cert', 'client-key']);

interface Profile { group: ClashProfileGroupOption; nodes: Map<string, Document>; hosts: Document; dns: Document; directory: string; }

export class SubscriptionCatalog {
  private readonly profiles = new Map<string, Profile>();
  private watchedFiles: Array<{ file: string; mtimeMs: number; size: number }> = [];
  private hasCachedLoad = false;
  public groups: ClashProfileGroupOption[] = [];
  public errors: string[] = [];

  constructor(public readonly directory: string | null = findVergeDirectory()) {}

  private trackFile(filePath: string): void {
    try { const st = fs.statSync(filePath); this.watchedFiles.push({ file: filePath, mtimeMs: st.mtimeMs, size: st.size }); }
    catch { this.watchedFiles.push({ file: filePath, mtimeMs: -1, size: -1 }); }
  }

  public isUnchangedOnDisk(): boolean {
    if (!this.hasCachedLoad) return false;
    if (!this.directory) return true;
    if (this.watchedFiles.length === 0) return !fs.existsSync(path.join(this.directory, 'profiles.yaml'));
    const now = Date.now();
    for (const item of this.watchedFiles) {
      try {
        const st = fs.statSync(item.file);
        if (st.size !== item.size || st.mtimeMs !== item.mtimeMs || Math.abs(now - st.mtimeMs) < 250) return false;
      } catch { if (item.size !== -1) return false; }
    }
    return true;
  }

  public refreshIfChanged(): boolean {
    if (this.isUnchangedOnDisk()) return false;
    this.refresh();
    return true;
  }

  private profileFile(item: Document): string {
    const file = String(item.file || `${item.uid}.yaml`);
    const candidates = path.isAbsolute(file) ? [file] : [path.join(this.directory!, 'profiles', file), path.join(this.directory!, file)];
    const found = candidates.find((c) => fs.existsSync(c));
    if (!found) throw new Error(`订阅文件不存在：${file}`);
    this.trackFile(found);
    return found;
  }

  private readNodes(document: Document, nodes: Map<string, Document>): void {
    const append = (entries: unknown, provider: Document = {}) => {
      if (!Array.isArray(entries)) return;
      if (provider['include-filter']) throw new Error('当前节点集合使用了尚未支持的 include-filter 表达式');
      const filterRe = typeof provider.filter === 'string' ? new RegExp(provider.filter) : null;
      const excludeRe = typeof provider['exclude-filter'] === 'string' ? new RegExp(provider['exclude-filter']) : null;
      const excludeTypes = typeof provider['exclude-type'] === 'string' ? new Set(provider['exclude-type'].split('|')) : null;
      const override = asObj(provider.override);
      const renames = Array.isArray(override['proxy-name'])
        ? override['proxy-name'].map((r) => { const o = asObj(r); return { re: new RegExp(String(o.pattern), 'g'), target: String(o.target) }; })
        : [];
      const prefix = String(override['additional-prefix'] || ''), suffix = String(override['additional-suffix'] || '');
      const extraProps = Object.fromEntries(Object.entries(override).filter(([k]) => k !== 'additional-prefix' && k !== 'additional-suffix' && k !== 'proxy-name'));

      for (const entry of entries) {
        const proxy = asObj(entry);
        if (typeof proxy.name !== 'string' || typeof proxy.type !== 'string') throw new Error('节点缺少名称或协议类型');
        if ((filterRe && !filterRe.test(proxy.name)) || (excludeRe && excludeRe.test(proxy.name)) || excludeTypes?.has(proxy.type)) continue;
        let name = proxy.name;
        for (const r of renames) name = name.replace(r.re, r.target);
        name = `${prefix}${name}${suffix}`;
        nodes.set(name, { ...structuredClone(proxy), ...extraProps, name });
      }
    };
    for (const key of ['prepend', 'prepend-proxies', 'proxies', 'append', 'append-proxies']) append(document[key]);
    for (const entry of Object.values(asObj(document['proxy-providers']))) {
      const provider = asObj(entry);
      if (provider.type === 'inline') append(provider.payload, provider);
      else {
        if (typeof provider.path !== 'string') throw new Error('订阅 provider 缺少本地缓存路径');
        const providerPath = path.resolve(this.directory!, provider.path);
        this.trackFile(providerPath);
        append(readYaml(providerPath).proxies, provider);
      }
    }
  }

  private applyExtension(document: Document, item: Document, name: string): Document {
    const file = this.profileFile(item);
    if (item.type !== 'script') return mergeDocument(document, readYaml(file, true));
    const context = createContext(
      Object.assign(Object.create(null), { inputJson: JSON.stringify(document), profileName: name }),
      { codeGeneration: { strings: false, wasm: false }, microtaskMode: 'afterEvaluate' }
    );
    const script = new Script(`${fs.readFileSync(file, 'utf8')}\nJSON.stringify(main(JSON.parse(inputJson), profileName));`, { filename: path.basename(file) });
    const result = JSON.parse(script.runInContext(context, { timeout: 500 }));
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('订阅扩展脚本必须返回配置对象');
    return result;
  }

  public refresh(): void {
    this.errors = [];
    this.profiles.clear();
    this.groups = [];
    this.watchedFiles = [];
    this.hasCachedLoad = true;
    if (!this.directory) return;
    const profilesPath = path.join(this.directory, 'profiles.yaml');
    if (!fs.existsSync(profilesPath)) return;
    this.trackFile(profilesPath);

    const index = readYaml(profilesPath);
    if (!Array.isArray(index.items)) throw new Error('Clash Verge 订阅索引缺少 items');
    const items = index.items.map(asObj);
    const current = new Set(Array.isArray(index.current) ? index.current.map(String) : [String(index.current)]);
    const byId = new Map(items.map((item) => [String(item.uid), item]));
    const chain = Array.isArray(index.chain) ? index.chain.map(String) : ['Merge', 'Script'];

    let dnsOverride: Document = {};
    const dnsSettings = path.join(this.directory, 'dns_config.yaml'), vergeSettings = path.join(this.directory, 'verge.yaml');
    this.trackFile(dnsSettings);
    this.trackFile(vergeSettings);
    this.trackFile(path.join(this.directory, 'clash-verge.yaml'));
    if (fs.existsSync(dnsSettings) && fs.existsSync(vergeSettings) && readYaml(vergeSettings).enable_dns_settings === true) {
      const doc = readYaml(dnsSettings);
      dnsOverride = { hosts: asObj(doc.hosts), dns: asObj(doc.dns) };
    }

    for (const item of items) {
      if (item.type !== 'remote' && item.type !== 'local') continue;
      try {
        const file = this.profileFile(item), name = String(item.name || item.uid);
        let document = readYaml(file);
        for (const key of ['proxies', 'groups', 'rules']) {
          const companion = byId.get(String(asObj(item.option)[key]));
          if (!companion) continue;
          const extra = readYaml(this.profileFile(companion), true), field = key === 'groups' ? 'proxy-groups' : key;
          document = mergeDocument(document, { [`prepend-${field}`]: extra.prepend || [], [`append-${field}`]: extra.append || [] });
          if (Array.isArray(extra.delete)) {
            const removed = new Set(extra.delete);
            document[field] = ((document[field] as unknown[]) || []).filter((entry) => !removed.has(typeof entry === 'string' ? entry : asObj(entry).name));
          }
        }
        document = mergeDocument(document, dnsOverride);
        for (const uid of chain) { const ext = byId.get(uid); if (ext) document = this.applyExtension(document, ext, name); }
        for (const key of ['merge', 'script']) { const ext = byId.get(String(asObj(item.option)[key])); if (ext) document = this.applyExtension(document, ext, name); }

        const nodes = new Map<string, Document>();
        this.readNodes(document, nodes);
        const uid = String(item.uid);
        const selectable = [...nodes].filter(([, p]) => !NON_SELECTABLE_TYPES.has(String(p.type || '').toLowerCase()));
        const group: ClashProfileGroupOption = {
          uid, name, type: String(item.type), isActive: current.has(uid), nodeCount: selectable.length,
          nodes: selectable.map(([nodeName, p]) => ({
            name: nodeName, type: String(p.type), isGroup: false,
            server: typeof p.server === 'string' ? p.server : undefined,
            port: typeof p.port === 'number' ? p.port : undefined,
            profileUid: uid, profileName: name,
          })),
        };
        this.profiles.set(uid, { group, nodes, hosts: asObj(document.hosts), dns: asObj(document.dns), directory: path.dirname(file) });
        this.groups.push(group);
      } catch (error) {
        this.errors.push(`${String(item.name || item.uid)}：${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }

  public capture(profileUid: string, nodeName: string): NodeSnapshot {
    const profile = this.profiles.get(profileUid);
    if (!profile) throw new Error('指定订阅不存在或读取失败，请检查订阅状态');
    const proxies: Document[] = [], visited = new Set<string>(), files: Record<string, string> = {};
    const copyResources = (value: Document, protocol: string): void => {
      for (const [key, entry] of Object.entries(value)) {
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) copyResources(entry as Document, protocol);
        if (protocol === 'wireguard' && key === 'private-key') continue;
        if (!RESOURCE_KEYS.has(key) || typeof entry !== 'string' || entry.includes('-----BEGIN')) continue;
        const resPath = [path.resolve(this.directory!, entry), path.resolve(profile.directory, entry)].find((f) => fs.existsSync(f));
        if (!resPath) throw new Error(`节点依赖文件不存在：${key}`);
        const bytes = fs.readFileSync(resPath), resName = `${createHash('sha256').update(bytes).digest('hex')}${path.extname(resPath)}`;
        files[resName] = bytes.toString('base64');
        value[key] = `assets/${resName}`;
      }
    };
    const runtimeFile = path.join(this.directory!, 'clash-verge.yaml');
    const dns = independentNodeDns(profile.dns, fs.existsSync(runtimeFile) ? asObj(readYaml(runtimeFile).dns) : {});
    const visiting = new Set<string>();
    const captureProxy = (name: string): void => {
      if (visiting.has(name)) throw new Error(`链式代理存在循环：${name}`);
      if (visited.has(name)) return;
      visiting.add(name); visited.add(name);
      const source = profile.nodes.get(name);
      if (!source) throw new Error(`节点或链式代理依赖不存在：${name}`);
      const proxy = structuredClone(source);
      copyResources(proxy, String(proxy.type));
      proxies.push(proxy);
      const dialer = typeof proxy['dialer-proxy'] === 'string' ? proxy['dialer-proxy'] : null;
      if (dialer && dialer !== 'DIRECT') captureProxy(dialer);
      visiting.delete(name);
    };
    captureProxy(nodeName);
    for (const name of dnsProxyReferences(dns, new Set(profile.nodes.keys()))) captureProxy(name);
    const value: Omit<NodeSnapshot, 'fingerprint'> = {
      schema: 1, profileUid, profileName: profile.group.name, nodeName, proxies, hosts: structuredClone(profile.hosts), dns, files,
    };
    return { ...value, fingerprint: snapshotFingerprint(value) };
  }
}
