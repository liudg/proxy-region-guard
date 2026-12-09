import { app } from 'electron';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { normalizeCliCommandName } from '../../src/shared/cliCommands';
import { PrivateChannelId } from '../../src/shared/types';
import {
  callWin32Helper, canonicalizeWinFsPathLower, isPidAlive, isProtectedSystemOrInfraImage,
  type PidKillTarget, queryWin32ProcessDetailsBatch, terminateProcessesByPids, terminateVerifiedPidsSync,
} from '../system';

export interface CliLeaseAcquireInput {
  command: string;
  channel: PrivateChannelId;
  shimPid: number;
  targetPath: string;
  cwd: string;
  settingsPath?: string;
  settingsPaths?: string[];
  claudeConfigDir?: string;
  anthropicBaseUrl?: string;
  nodeOptions?: string;
  signal: AbortSignal;
}

export type CliLeaseAcquireDecision = { ok: true; port: number; strict: boolean } | { ok: false; error: string };

export interface ActiveCliSession {
  readonly sessionId: string;
  readonly command: string;
  readonly channel: PrivateChannelId;
  readonly strict: boolean;
  readonly shimPid: number;
  readonly shimExecutablePath: string;
  readonly shimCreationTimeMs: number;
  childPid: number | null;
  childImageNameLower: string | null;
  childExecutablePath: string | null;
  childCreationTimeMs: number;
  childIsManagedShellWrapper: boolean;
  hasReportedStarted: boolean;
  readonly targetPath: string;
  readonly cwd: string;
  readonly startedAt: number;
  readonly socket: net.Socket;
}

export interface CliSessionServerHandlers {
  onAcquireLease: (input: CliLeaseAcquireInput) => Promise<CliLeaseAcquireDecision>;
  onSessionsChanged: () => void;
}

interface VerifiedShimClientIdentity { ok: boolean; executablePath: string; creationTimeMs: number; }

const PROOF_PIPE_RE = /^guard-cli-proof-\d+-[a-f0-9]{32}$/i;
const unverifiedShim = (): VerifiedShimClientIdentity => ({ ok: false, executablePath: '', creationTimeMs: 0 });

async function verifyShimPipeClientViaWin32(shimPid: number, proofPipeName: string, proofNonce: string, signal?: AbortSignal): Promise<VerifiedShimClientIdentity> {
  if (process.platform !== 'win32' || !proofPipeName || !PROOF_PIPE_RE.test(proofPipeName) || !proofNonce) return unverifiedShim();
  try {
    const res = await callWin32Helper('verifyPipeProof', { shimPid, proofPipeName, proofNonce }, { timeoutMs: 4500, signal });
    return res.verified && res.exe ? { ok: true, executablePath: String(res.exe), creationTimeMs: Number(res.createdMs) || 0 } : unverifiedShim();
  } catch { return unverifiedShim(); }
}

export class CliSessionServer {
  private server: net.Server | null = null;
  private tokenBuf: Buffer | null = null;
  private endpointFilePath: string | null = null;
  private stopped = false;
  private readonly sessions = new Map<string, ActiveCliSession>();
  private readonly claimedShimPids = new Set<number>();
  private readonly rawSockets = new Set<net.Socket>();
  private readonly pendingAbortControllers = new Set<AbortController>();

  constructor(
    private readonly handlers: CliSessionServerHandlers,
    private readonly userDataDirProvider: () => string = () => app.getPath('userData'),
    private readonly shimsDirProvider?: () => string
  ) {}

  private getExpectedShimsDir(): string { return this.shimsDirProvider ? this.shimsDirProvider() : path.join(this.userDataDirProvider(), 'shims'); }
  public getEndpointFilePath(): string { return path.join(this.userDataDirProvider(), 'cli-session-endpoint.json'); }

  public getActiveSessions(channel?: PrivateChannelId): ActiveCliSession[] {
    const list: ActiveCliSession[] = [];
    for (const s of this.sessions.values()) if (!channel || s.channel === channel) list.push(s);
    return list;
  }

  public getActiveSessionCount(channel: PrivateChannelId): number {
    let count = 0;
    for (const s of this.sessions.values()) if (s.channel === channel) count++;
    return count;
  }

  public getActiveCountsByCommand(channel: PrivateChannelId): Map<string, number> {
    const map = new Map<string, number>();
    for (const s of this.sessions.values()) if (s.channel === channel) map.set(s.command, (map.get(s.command) || 0) + 1);
    return map;
  }

  public getAuthorizedPids(channel?: PrivateChannelId): Set<number> {
    const pids = new Set<number>();
    for (const s of this.sessions.values()) {
      if (channel && s.channel !== channel) continue;
      if (s.shimPid > 4) pids.add(s.shimPid);
      if (s.childPid && s.childPid > 4) pids.add(s.childPid);
    }
    return pids;
  }

  public hasInFlightAcquireRequests(): boolean { return this.pendingAbortControllers.size > 0; }

  public abortInFlightAcquires(reason = '守护路由或系统状态正在切换'): void {
    const abortErr = Object.assign(new Error(reason), { name: 'AbortError' });
    for (const ctrl of this.pendingAbortControllers) if (!ctrl.signal.aborted) ctrl.abort(abortErr);
  }

  public async start(): Promise<void> {
    if (this.server && !this.stopped) return;
    this.stopped = false;
    const userDataDir = this.userDataDirProvider();
    fs.mkdirSync(userDataDir, { recursive: true });

    const pipeName = `proxy-region-guard-cli-${process.pid}-${randomUUID()}`, tokenHex = randomBytes(32).toString('hex');
    this.tokenBuf = Buffer.from(tokenHex, 'utf-8');

    const srv = net.createServer((socket) => this.handleClientConnection(socket));
    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      srv.listen({ path: `\\\\.\\pipe\\${pipeName}`, readableAll: false, writableAll: false }, () => { srv.removeListener('error', reject); resolve(); });
    });
    if (this.stopped) { srv.close(); return; }
    srv.on('error', (err) => console.error('[CliSessionServer Pipe Error]', err));
    this.server = srv;

    const endpointFile = this.getEndpointFilePath();
    this.endpointFilePath = endpointFile;
    const tmpFile = `${endpointFile}.${randomUUID()}.tmp`;
    try {
      fs.writeFileSync(tmpFile, JSON.stringify({ pipeName, token: tokenHex, pid: process.pid }, null, 2) + '\n', { encoding: 'utf-8', mode: 0o600 });
      fs.renameSync(tmpFile, endpointFile);
    } finally { if (fs.existsSync(tmpFile)) fs.rmSync(tmpFile, { force: true }); }
  }

  private verifyToken(candidate: unknown): boolean {
    if (typeof candidate !== 'string' || !this.tokenBuf) return false;
    const buf = Buffer.from(candidate, 'utf-8');
    return buf.length === this.tokenBuf.length && timingSafeEqual(buf, this.tokenBuf);
  }

  private sendJsonLine(socket: net.Socket, payload: Record<string, unknown>): void {
    if (!socket.destroyed && socket.writable) { try { socket.write(JSON.stringify(payload) + '\n', 'utf-8'); } catch { /* closed */ } }
  }

  private rejectAndCloseSocket(socket: net.Socket, errorMsg: string): void {
    if (socket.destroyed) return;
    this.sendJsonLine(socket, { ok: false, error: errorMsg });
    try { socket.end(); } catch { socket.destroy(); }
  }

  private async verifyShimProcessIdentity(shimPid: number, command: string, proofPipeName: string, proofNonce: string, signal: AbortSignal): Promise<VerifiedShimClientIdentity> {
    if (!Number.isInteger(shimPid) || shimPid <= 4 || shimPid === process.pid || shimPid === process.ppid || !isPidAlive(shimPid)) return unverifiedShim();
    if (process.platform !== 'win32') return { ok: true, executablePath: '', creationTimeMs: Date.now() };
    const winVerified = await verifyShimPipeClientViaWin32(shimPid, proofPipeName, proofNonce, signal);
    if (!winVerified.ok || !winVerified.executablePath || isProtectedSystemOrInfraImage(path.basename(winVerified.executablePath).toLowerCase(), true)) return unverifiedShim();
    const actualExeNorm = canonicalizeWinFsPathLower(winVerified.executablePath);
    const expectedExeNorm = `${canonicalizeWinFsPathLower(this.getExpectedShimsDir())}\\${command}.exe`;
    return actualExeNorm === expectedExeNorm ? winVerified : unverifiedShim();
  }

  private getAbortReasonText(connAbort: AbortController): string {
    const reason = connAbort.signal.reason;
    if (reason instanceof Error && reason.message) return `已取消启动请求：${reason.message}`;
    if (typeof reason === 'string' && reason.trim()) return `已取消启动请求：${reason.trim()}`;
    return '安全策略或路由状态变更已取消本次启动请求，请重新执行命令';
  }

  private handleClientConnection(socket: net.Socket): void {
    if (this.stopped || this.rawSockets.size >= 256) return void socket.destroy();
    this.rawSockets.add(socket);
    socket.setEncoding('utf-8');

    const connAbort = new AbortController();
    const ctx = {
      ownedSessionId: null as string | null,
      claimedShimPid: null as number | null,
      hasAttemptedAcquire: false,
      unauthTimer: setTimeout(() => { if (!ctx.hasAttemptedAcquire && !socket.destroyed) socket.destroy(); }, 5000),
    };
    ctx.unauthTimer.unref?.();
    const releaseClaim = () => { if (ctx.claimedShimPid !== null) { this.claimedShimPids.delete(ctx.claimedShimPid); ctx.claimedShimPid = null; } };

    socket.once('close', () => {
      clearTimeout(ctx.unauthTimer);
      if (!connAbort.signal.aborted) connAbort.abort(Object.assign(new Error('CLI 终端管道已断开'), { name: 'AbortError' }));
      this.pendingAbortControllers.delete(connAbort);
      this.rawSockets.delete(socket);
      releaseClaim();
      if (ctx.ownedSessionId && this.sessions.delete(ctx.ownedSessionId)) { ctx.ownedSessionId = null; this.handlers.onSessionsChanged(); }
    });
    socket.on('error', () => { if (!socket.destroyed) socket.destroy(); });

    let buffer = '';
    let lineChain = Promise.resolve();
    socket.on('data', (chunk: string) => {
      buffer += chunk;
      if (buffer.length > 65536) return void socket.destroy();
      let nl = buffer.indexOf('\n');
      while (nl >= 0) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        nl = buffer.indexOf('\n');
        if (!line) continue;
        lineChain = lineChain.then(() => this.handleMessageLine(socket, line, connAbort, ctx, releaseClaim)).catch(() => { if (!socket.destroyed) socket.destroy(); });
      }
    });
  }

  private async handleMessageLine(
    socket: net.Socket,
    line: string,
    connAbort: AbortController,
    ctx: { ownedSessionId: string | null; claimedShimPid: number | null; hasAttemptedAcquire: boolean; unauthTimer: ReturnType<typeof setTimeout> },
    releaseClaim: () => void
  ): Promise<void> {
    if (socket.destroyed) return;
    if (this.stopped) return void this.rejectAndCloseSocket(socket, '代理地区卫士已停止，已取消本次启动请求');

    let parsed: unknown;
    try { parsed = JSON.parse(line); } catch { return void socket.destroy(); }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return void socket.destroy();
    const msg = parsed as Record<string, unknown>, type = typeof msg.type === 'string' ? msg.type : '';

    if (type === 'acquire') {
      if (ctx.hasAttemptedAcquire) return void socket.destroy();
      ctx.hasAttemptedAcquire = true;
      clearTimeout(ctx.unauthTimer);

      if (!this.verifyToken(msg.token)) return void this.rejectAndCloseSocket(socket, 'CLI 会话鉴权令牌无效，请重试或重启代理地区卫士');
      const command = normalizeCliCommandName(typeof msg.command === 'string' ? msg.command : '');
      const isClaudeCmd = command === 'claude' || command.startsWith('claude-');
      const requestedChannel: PrivateChannelId = isClaudeCmd || msg.channel === 'claude' ? 'claude' : 'antigravity';
      const shimPid = Number(msg.shimPid);
      if (!command || !Number.isInteger(shimPid) || shimPid <= 4) return void this.rejectAndCloseSocket(socket, '无效的 CLI 会话请求参数');
      if (this.claimedShimPids.has(shimPid)) return void this.rejectAndCloseSocket(socket, 'CLI 垫片进程会话已被占用，拒绝重复或伪造连接签发代理租约');
      this.claimedShimPids.add(shimPid);
      ctx.claimedShimPid = shimPid;

      const strField = (k: string) => (typeof msg[k] === 'string' ? (msg[k] as string) : '');
      const targetPath = strField('targetPath'), cwd = strField('cwd');

      this.pendingAbortControllers.add(connAbort);
      let shimIdentity: VerifiedShimClientIdentity;
      try { shimIdentity = await this.verifyShimProcessIdentity(shimPid, command, strField('proofPipeName'), strField('proofNonce'), connAbort.signal); }
      finally { this.pendingAbortControllers.delete(connAbort); }

      if (socket.destroyed) return;
      if (this.stopped || connAbort.signal.aborted) { releaseClaim(); return void this.rejectAndCloseSocket(socket, this.getAbortReasonText(connAbort)); }
      if (!shimIdentity.ok) { releaseClaim(); return void this.rejectAndCloseSocket(socket, 'CLI 垫片进程路径或管道客户端操作系统身份核验未通过，拒绝签发代理会话租约'); }

      this.pendingAbortControllers.add(connAbort);
      let decision: CliLeaseAcquireDecision;
      try {
        decision = await this.handlers.onAcquireLease({
          command, channel: requestedChannel, shimPid, targetPath, cwd,
          settingsPath: strField('settingsPath'),
          settingsPaths: Array.isArray(msg.settingsPaths) ? msg.settingsPaths.filter((item): item is string => typeof item === 'string') : undefined,
          claudeConfigDir: strField('claudeConfigDir'),
          anthropicBaseUrl: strField('anthropicBaseUrl'),
          nodeOptions: strField('nodeOptions'),
          signal: connAbort.signal,
        });
      } catch (err) {
        decision = { ok: false, error: err instanceof Error ? err.message : String(err) };
      } finally { this.pendingAbortControllers.delete(connAbort); }

      if (socket.destroyed) return;
      if (this.stopped || connAbort.signal.aborted) { releaseClaim(); return void this.rejectAndCloseSocket(socket, this.getAbortReasonText(connAbort)); }
      if (!decision.ok) { releaseClaim(); return void this.rejectAndCloseSocket(socket, decision.error); }

      const sessionId = randomUUID();
      this.sessions.set(sessionId, {
        sessionId, command, channel: requestedChannel, strict: decision.strict,
        shimPid, shimExecutablePath: shimIdentity.executablePath, shimCreationTimeMs: shimIdentity.creationTimeMs,
        childPid: null, childImageNameLower: null, childExecutablePath: null, childCreationTimeMs: 0,
        childIsManagedShellWrapper: false, hasReportedStarted: false,
        targetPath, cwd, startedAt: Date.now(), socket,
      });
      ctx.ownedSessionId = sessionId;
      this.handlers.onSessionsChanged();

      const hostPort = `127.0.0.1:${decision.port}`;
      this.sendJsonLine(socket, {
        ok: true, sessionId, httpProxy: `http://${hostPort}`, socksProxy: `socks5h://${hostPort}`, noProxy: 'localhost,127.0.0.1,::1', strict: decision.strict,
      });
      return;
    }

    const activeSid = ctx.ownedSessionId;
    if (!activeSid || msg.sessionId !== activeSid) return void socket.destroy();
    const activeSession = this.sessions.get(activeSid);
    if (!activeSession) return;

    if (type === 'started') {
      if (activeSession.hasReportedStarted) return void socket.destroy();
      activeSession.hasReportedStarted = true;
      const childPid = Number(msg.childPid);
      if (!Number.isInteger(childPid) || childPid <= 4 || childPid === process.pid || childPid === process.ppid || childPid === activeSession.shimPid) {
        return void socket.destroy();
      }
      if (!isPidAlive(childPid)) return;

      let queryRes = await queryWin32ProcessDetailsBatch([childPid]);
      if ((queryRes.queryFailed || !queryRes.records.get(childPid)) && isPidAlive(childPid) && !socket.destroyed && !this.stopped) {
        await sleep(100);
        queryRes = await queryWin32ProcessDetailsBatch([childPid]);
      }
      if (socket.destroyed || this.stopped || this.sessions.get(activeSid) !== activeSession) return;

      const detail = queryRes.records.get(childPid);
      if (!detail) { if (isPidAlive(childPid)) socket.destroy(); return; }

      const childExeBase = path.basename(detail.executablePath || '').toLowerCase(), cmdLineLower = (detail.commandLine || '').toLowerCase();
      const isDirectChild = detail.parentPid === activeSession.shimPid;
      const isManagedShellWrapper = isDirectChild && ((childExeBase === 'cmd.exe' && cmdLineLower.includes('/d /s /c')) || (childExeBase === 'powershell.exe' && cmdLineLower.includes('-file ')));
      if (!isDirectChild || !childExeBase || (!isManagedShellWrapper && isProtectedSystemOrInfraImage(childExeBase, true))) return void socket.destroy();

      activeSession.childPid = childPid;
      activeSession.childImageNameLower = childExeBase;
      activeSession.childExecutablePath = detail.executablePath || null;
      activeSession.childCreationTimeMs = detail.creationTimeMs || 0;
      activeSession.childIsManagedShellWrapper = isManagedShellWrapper;
      this.handlers.onSessionsChanged();
      return;
    }

    if (type === 'exited') {
      if (this.sessions.delete(activeSid)) this.handlers.onSessionsChanged();
      socket.end();
      return;
    }
    socket.destroy();
  }

  private buildSessionKillTargets(session: ActiveCliSession): PidKillTarget[] {
    const out: PidKillTarget[] = [];
    if (session.childPid && session.childPid > 4 && isPidAlive(session.childPid)) {
      out.push({
        pid: session.childPid, label: `${session.command} CLI`,
        ...(session.childImageNameLower ? { expectedImageNames: [session.childImageNameLower] } : {}),
        ...(session.childExecutablePath ? { expectedExecutablePath: session.childExecutablePath } : {}),
        expectedParentPid: session.shimPid,
        ...(session.childCreationTimeMs > 0 ? { maxCreationTimeMs: session.childCreationTimeMs } : {}),
        allowManagedShellWrapper: session.childIsManagedShellWrapper,
      });
    }
    if (session.shimPid > 4 && isPidAlive(session.shimPid)) {
      out.push({
        pid: session.shimPid, label: `${session.command} CLI`, expectedImageNames: [`${session.command}.exe`],
        ...(session.shimExecutablePath ? { expectedExecutablePath: session.shimExecutablePath } : {}),
        ...(session.shimCreationTimeMs > 0 ? { maxCreationTimeMs: session.shimCreationTimeMs } : {}),
      });
    }
    return out;
  }

  public async terminateChannelSessions(
    channel: PrivateChannelId,
    reason: string
  ): Promise<{ killedCount: number; killedSummary: string[]; failedPids: number[]; errorDetail?: string }> {
    if (channel === 'claude') this.abortInFlightAcquires(reason);
    const targets = this.getActiveSessions(channel);
    if (targets.length === 0) return { killedCount: 0, killedSummary: [], failedPids: [] };

    const candidatePids: number[] = [];
    for (const session of targets) {
      if (session.childPid && session.childPid > 4) candidatePids.push(session.childPid);
      if (session.shimPid > 4) candidatePids.push(session.shimPid);
      this.sendJsonLine(session.socket, { type: 'kill', reason });
    }

    const waitDeadline = Date.now() + 350;
    while (Date.now() < waitDeadline && candidatePids.some((pid) => isPidAlive(pid))) await sleep(25);

    const stillAliveTargets: PidKillTarget[] = [];
    for (const session of targets) stillAliveTargets.push(...this.buildSessionKillTargets(session));
    const fallbackErrorDetail = stillAliveTargets.length > 0 ? (await terminateProcessesByPids(stillAliveTargets, { forbidAntigravity: true })).errorDetail : undefined;

    const killedByCmd = new Map<string, number>(), failedPidSet = new Set<number>();
    let killedSessions = 0;
    for (const session of targets) {
      const childAlive = Boolean(session.childPid && session.childPid > 4 && isPidAlive(session.childPid));
      const shimAlive = session.shimPid > 4 && isPidAlive(session.shimPid);
      if (!childAlive && !shimAlive) {
        this.sessions.delete(session.sessionId);
        if (!session.socket.destroyed) session.socket.destroy();
        killedSessions++;
        killedByCmd.set(session.command, (killedByCmd.get(session.command) || 0) + 1);
      } else {
        if (childAlive && session.childPid) failedPidSet.add(session.childPid);
        if (shimAlive) failedPidSet.add(session.shimPid);
      }
    }

    this.handlers.onSessionsChanged();
    const failedPids = [...failedPidSet].sort((a, b) => a - b);
    const killedSummary = Array.from(killedByCmd.entries()).map(([cmd, cnt]) => (cnt > 1 ? `${cmd} CLI (×${cnt})` : `${cmd} CLI`));
    return {
      killedCount: killedSessions, killedSummary, failedPids,
      errorDetail: failedPids.length > 0 ? fallbackErrorDetail || `部分 CLI 会话进程未能终止 (PID=${failedPids.join(',')})` : undefined,
    };
  }

  public stop(terminateStrictClaudeSync = true): void {
    if (this.stopped) return;
    this.stopped = true;
    this.abortInFlightAcquires('代理地区卫士已停止');
    if (this.endpointFilePath && fs.existsSync(this.endpointFilePath)) {
      try { fs.rmSync(this.endpointFilePath, { force: true }); } catch { /* ignore */ }
    }
    this.endpointFilePath = null;

    const strictPids: number[] = [], expectedImageByPid = new Map<number, Set<string>>();
    for (const session of this.sessions.values()) {
      if (session.strict || session.channel === 'claude') {
        this.sendJsonLine(session.socket, { type: 'kill', reason: '代理地区卫士已退出，同步关闭受保护的 Claude CLI 会话' });
        if (session.childPid && session.childPid > 4) {
          strictPids.push(session.childPid);
          if (session.childImageNameLower) expectedImageByPid.set(session.childPid, new Set([session.childImageNameLower]));
        }
        if (session.shimPid > 4) {
          strictPids.push(session.shimPid);
          expectedImageByPid.set(session.shimPid, new Set([`${session.command}.exe`]));
        }
      }
    }
    this.sessions.clear();
    this.claimedShimPids.clear();
    if (terminateStrictClaudeSync && strictPids.length > 0) terminateVerifiedPidsSync(strictPids, { forbidAntigravity: true, expectedImageByPid });
    for (const sock of this.rawSockets) if (!sock.destroyed) sock.destroy();
    this.rawSockets.clear();
    if (this.server) {
      const srv = this.server;
      this.server = null;
      try { srv.close(); } catch { /* ignore */ }
    }
  }
}
