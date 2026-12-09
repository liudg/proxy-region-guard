import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { CountryResponse, Reader } from 'maxmind';
import { getCountryNameZh, isValidIsoCountryCode } from '../../src/shared/countries';

type AnyGeoRecord = CountryResponse & { country_code?: string };
const READER_IDLE_RELEASE_MS = 300_000;
const MAX_IP_CACHE_ENTRIES = 1024;

export class GeoIpService {
  private mmdbFilePath: string | null = null;
  private reader: Reader<AnyGeoRecord> | null = null;
  private releaseTimer: NodeJS.Timeout | null = null;
  private readonly mmdbIpCache = new Map<string, string | null>();
  private dbSourceDescription = '未加载离线库';

  public async init(appRootPath: string): Promise<void> {
    this.mmdbFilePath = null;
    this.reader = null;
    this.mmdbIpCache.clear();
    if (this.releaseTimer) { clearTimeout(this.releaseTimer); this.releaseTimer = null; }
    const resPath = process.resourcesPath || '';
    const candidates = [
      resPath ? path.join(resPath, 'geolite2-country.mmdb') : '',
      path.join(appRootPath, 'resources', 'geolite2-country.mmdb'),
      path.join(appRootPath, 'node_modules', '@ip-location-db', 'geolite2-country-mmdb', 'geolite2-country.mmdb'),
    ].filter(Boolean);

    for (const file of candidates) {
      try {
        const st = await fs.promises.stat(file);
        if (st.isFile() && st.size > 1024) {
          this.reader = new Reader<AnyGeoRecord>(await fs.promises.readFile(file));
          this.mmdbFilePath = file;
          this.scheduleReaderRelease();
          this.dbSourceDescription = '内置离线库 (GeoLite2-Country.mmdb)';
          return;
        }
      } catch { /* next */ }
    }
    throw new Error('离线 GeoIP 数据库 (geolite2-country.mmdb) 缺失或已损坏，已阻断启动');
  }

  public getSourceDescription(): string { return this.dbSourceDescription; }
  public isReaderLoaded(): boolean { return this.reader !== null; }
  public releaseCachedReader(): void { this.reader = null; }

  private scheduleReaderRelease(): void {
    if (this.releaseTimer) clearTimeout(this.releaseTimer);
    this.releaseTimer = setTimeout(() => { this.releaseTimer = null; this.reader = null; }, READER_IDLE_RELEASE_MS);
    this.releaseTimer.unref?.();
  }

  private getOrLoadReader(): Reader<AnyGeoRecord> | null {
    if (!this.mmdbFilePath) return null;
    if (!this.reader) {
      try { this.reader = new Reader<AnyGeoRecord>(fs.readFileSync(this.mmdbFilePath)); } catch { return null; }
    }
    this.scheduleReaderRelease();
    return this.reader;
  }

  private lookupMmdbCountryCode(cleanIp: string, strict: boolean): string | null {
    if (this.mmdbIpCache.has(cleanIp)) {
      const hit = this.mmdbIpCache.get(cleanIp) ?? null;
      this.mmdbIpCache.delete(cleanIp);
      this.mmdbIpCache.set(cleanIp, hit);
      return hit;
    }
    const reader = this.getOrLoadReader();
    if (!reader) { if (strict) throw new Error('离线 GeoIP 数据库未就绪'); return null; }
    let code: string | null = null;
    try {
      const rec = reader.get(cleanIp);
      const cand = rec?.country?.iso_code || rec?.country_code || rec?.registered_country?.iso_code;
      if (isValidIsoCountryCode(cand)) code = cand.trim().toUpperCase();
    } catch (err) {
      if (strict) throw new Error(`读取离线 GeoIP 数据库失败 (${cleanIp})：${err instanceof Error ? err.message : String(err)}`);
      return null;
    }
    if (this.mmdbIpCache.size >= MAX_IP_CACHE_ENTRIES) {
      const oldest = this.mmdbIpCache.keys().next().value;
      if (oldest !== undefined) this.mmdbIpCache.delete(oldest);
    }
    this.mmdbIpCache.set(cleanIp, code);
    return code;
  }

  public lookupOfflineStrict(ip: string): { countryCode: string; countryName: string } {
    const cleanIp = ip.trim();
    if (!net.isIP(cleanIp)) throw new Error(`无效的出口 IP：${ip}`);
    if (!this.mmdbFilePath) throw new Error('离线 GeoIP 数据库未就绪');
    const code = this.lookupMmdbCountryCode(cleanIp, true);
    if (!code) throw new Error(`离线 GeoIP 数据库无法确定出口 ${cleanIp} 的国家`);
    return { countryCode: code, countryName: getCountryNameZh(code) };
  }

  public lookup(ip: string, fallbackLoc?: string): { countryCode: string; countryName: string } {
    const cleanIp = ip.trim();
    let code = net.isIP(cleanIp) ? this.lookupMmdbCountryCode(cleanIp, false) : null;
    if (!code && isValidIsoCountryCode(fallbackLoc)) code = fallbackLoc.trim().toUpperCase();
    const finalCode = code || 'UNKNOWN';
    return { countryCode: finalCode, countryName: getCountryNameZh(finalCode) };
  }
}
