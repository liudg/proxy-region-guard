import { app } from 'electron';
import { execFile } from 'node:child_process';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { normalizeCliCommandName } from '../../src/shared/cliCommands';
import { PrivateChannelId } from '../../src/shared/types';
import {
  canonicalizeWinFsPathLower,
  decodeWinConsoleBuffer,
  isPidAlive,
  isProtectedSystemOrInfraImage,
  type PidKillTarget,
  queryWin32ProcessDetailsBatch,
  resolveWindowsPowerShellExe,
  terminateProcessesByPids,
  terminateVerifiedPidsSync,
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

export type CliLeaseAcquireDecision =
  | {
      ok: true;
      port: number;
      strict: boolean;
    }
  | {
      ok: false;
      error: string;
    };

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

interface VerifiedShimClientIdentity {
  ok: boolean;
  executablePath: string;
  creationTimeMs: number;
}

function verifyShimPipeClientViaWin32(
  shimPid: number,
  proofPipeName: string,
  proofNonce: string
): Promise<VerifiedShimClientIdentity> {
  if (
    process.platform !== 'win32' ||
    !proofPipeName ||
    !/^guard-cli-proof-\d+-[a-f0-9]{32}$/i.test(proofPipeName) ||
    !proofNonce
  ) {
    return Promise.resolve({ ok: false, executablePath: '', creationTimeMs: 0 });
  }

  const psCmd = [
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$ErrorActionPreference = "Stop"',
    '$sig = \'[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle Pipe, out uint ServerProcessId);\'',
    '$native = Add-Type -MemberDefinition $sig -Name "GuardPipeClientAuth" -Namespace "ProxyRegionGuard" -PassThru',
    '$cli = New-Object System.IO.Pipes.NamedPipeClientStream(".", $env:GUARD_PROOF_PIPE, [System.IO.Pipes.PipeDirection]::InOut)',
    '$ownerPid = [uint32]0',
    '$nonce = ""',
    'try {',
    '  $cli.Connect(1500)',
    '  if (-not $native::GetNamedPipeServerProcessId($cli.SafePipeHandle, [ref]$ownerPid)) { throw "GetNamedPipeServerProcessId failed" }',
    '  $sr = New-Object System.IO.StreamReader($cli, [System.Text.Encoding]::ASCII, $false, 256, $true)',
    '  $nonce = [string]$sr.ReadLine()',
    '} finally { $cli.Dispose() }',
    'if (($ownerPid -ne [uint32]$env:GUARD_SHIM_PID) -or ($nonce -ne $env:GUARD_PROOF_NONCE)) {',
    '  @{ ok = $false } | ConvertTo-Json -Compress',
    '  exit 0',
    '}',
    '$epoch = [datetime]"1970-01-01T00:00:00Z"',
    '$p = Get-CimInstance Win32_Process -Filter ("ProcessId=" + $env:GUARD_SHIM_PID) | Select-Object -First 1 ProcessId,ExecutablePath,CreationDate',
    'if ($null -eq $p) { @{ ok = $false } | ConvertTo-Json -Compress; exit 0 }',
    '$cm = [int64]0',
    'if ($p.CreationDate) { try { if ($p.CreationDate -is [datetime]) { $cm = [int64]($p.CreationDate.ToUniversalTime() - $epoch).TotalMilliseconds } else { $cm = [int64]([System.Management.ManagementDateTimeConverter]::ToDateTime([string]$p.CreationDate).ToUniversalTime() - $epoch).TotalMilliseconds } } catch { $cm = 0 } }',
    '@{ ok = $true; exe = [string]$p.ExecutablePath; createdMs = $cm } | ConvertTo-Json -Compress',
  ].join('; ');

  const cleanEnv = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath')
  );

  return new Promise((resolve) => {
    execFile(
      resolveWindowsPowerShellExe(),
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psCmd],
      {
        encoding: 'buffer',
        windowsHide: true,
        timeout: 4500,
        maxBuffer: 512 * 1024,
        env: {
          ...cleanEnv,
          GUARD_SHIM_PID: String(shimPid),
          GUARD_PROOF_PIPE: proofPipeName,
          GUARD_PROOF_NONCE: proofNonce,
        },
      },
      (err, stdout) => {
        if (err || !stdout) {
          resolve({ ok: false, executablePath: '', creationTimeMs: 0 });
          return;
        }
        try {
          const text = decodeWinConsoleBuffer(stdout).trim();
          if (!text) {
            resolve({ ok: false, executablePath: '', creationTimeMs: 0 });
            return;
          }
          const parsed = JSON.parse(text) as {
            ok?: boolean;
            exe?: string;
            createdMs?: number;
          };
          if (!parsed?.ok || !parsed.exe) {
            resolve({ ok: false, executablePath: '', creationTimeMs: 0 });
            return;
          }
          resolve({
            ok: true,
            executablePath: String(parsed.exe),
            creationTimeMs: Number(parsed.createdMs) || 0,
          });
        } catch {
          resolve({ ok: false, executablePath: '', creationTimeMs: 0 });
        }
      }
    );
  });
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

  private getExpectedShimsDir(): string {
    if (this.shimsDirProvider) {
      return this.shimsDirProvider();
    }
    return path.join(this.userDataDirProvider(), 'shims');
  }

  public getEndpointFilePath(): string {
    return path.join(this.userDataDirProvider(), 'cli-session-endpoint.json');
  }

  public getActiveSessions(channel?: PrivateChannelId): ActiveCliSession[] {
    const list: ActiveCliSession[] = [];
    for (const session of this.sessions.values()) {
      if (!channel || session.channel === channel) {
        list.push(session);
      }
    }
    return list;
  }

  public getActiveSessionCount(channel: PrivateChannelId): number {
    let count = 0;
    for (const session of this.sessions.values()) {
      if (session.channel === channel) count++;
    }
    return count;
  }

  public getActiveCountsByCommand(channel: PrivateChannelId): Map<string, number> {
    const map = new Map<string, number>();
    for (const session of this.sessions.values()) {
      if (session.channel !== channel) continue;
      map.set(session.command, (map.get(session.command) || 0) + 1);
    }
    return map;
  }

  public getAuthorizedPids(channel?: PrivateChannelId): Set<number> {
    const pids = new Set<number>();
    for (const session of this.sessions.values()) {
      if (channel && session.channel !== channel) continue;
      if (session.shimPid > 4) pids.add(session.shimPid);
      if (session.childPid && session.childPid > 4) pids.add(session.childPid);
    }
    return pids;
  }

  public hasInFlightAcquireRequests(): boolean {
    return this.pendingAbortControllers.size > 0;
  }

  public abortInFlightAcquires(reason = '守护路由或系统状态正在切换'): void {
    const abortErr = Object.assign(new Error(reason), { name: 'AbortError' });
    for (const ctrl of this.pendingAbortControllers) {
      if (!ctrl.signal.aborted) {
        ctrl.abort(abortErr);
      }
    }
  }

  public async start(): Promise<void> {
    if (this.server && !this.stopped) return;
    this.stopped = false;

    const userDataDir = this.userDataDirProvider();
    fs.mkdirSync(userDataDir, { recursive: true });

    const pipeName = `proxy-region-guard-cli-${process.pid}-${randomUUID()}`;
    const pipePath = `\\\\.\\pipe\\${pipeName}`;
    const tokenHex = randomBytes(32).toString('hex');
    this.tokenBuf = Buffer.from(tokenHex, 'utf-8');

    const srv = net.createServer((socket) => {
      this.handleClientConnection(socket);
    });

    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      // 显式关闭 readableAll / writableAll，仅允许当前登录用户 SID（含同账户 UAC 令牌）访问命名管道，禁止机器其他账户连接
      srv.listen(
        {
          path: pipePath,
          readableAll: false,
          writableAll: false,
        },
        () => {
          srv.removeListener('error', reject);
          resolve();
        }
      );
    });

    if (this.stopped) {
      srv.close();
      return;
    }

    srv.on('error', (err) => {
      console.error('[CliSessionServer Pipe Error]', err);
    });

    this.server = srv;
    const endpointFile = this.getEndpointFilePath();
    this.endpointFilePath = endpointFile;
    const tmpFile = `${endpointFile}.${randomUUID()}.tmp`;
    try {
      fs.writeFileSync(
        tmpFile,
        JSON.stringify(
          {
            pipeName,
            token: tokenHex,
            pid: process.pid,
          },
          null,
          2
        ) + '\n',
        { encoding: 'utf-8', mode: 0o600 }
      );
      fs.renameSync(tmpFile, endpointFile);
    } finally {
      if (fs.existsSync(tmpFile)) {
        fs.rmSync(tmpFile, { force: true });
      }
    }
  }

  private verifyToken(candidate: unknown): boolean {
    if (typeof candidate !== 'string' || !this.tokenBuf) return false;
    const candidateBuf = Buffer.from(candidate, 'utf-8');
    if (candidateBuf.length !== this.tokenBuf.length) return false;
    return timingSafeEqual(candidateBuf, this.tokenBuf);
  }

  private sendJsonLine(socket: net.Socket, payload: Record<string, unknown>): void {
    if (socket.destroyed || !socket.writable) return;
    try {
      socket.write(JSON.stringify(payload) + '\n', 'utf-8');
    } catch {
      // socket closed concurrently
    }
  }

  private rejectAndCloseSocket(socket: net.Socket, errorMsg: string): void {
    if (socket.destroyed) return;
    this.sendJsonLine(socket, {
      ok: false,
      error: errorMsg,
    });
    try {
      socket.end();
    } catch {
      socket.destroy();
    }
  }

  private async verifyShimProcessIdentity(
    shimPid: number,
    command: string,
    proofPipeName: string,
    proofNonce: string
  ): Promise<VerifiedShimClientIdentity> {
    if (
      !Number.isInteger(shimPid) ||
      shimPid <= 4 ||
      shimPid === process.pid ||
      shimPid === process.ppid ||
      !isPidAlive(shimPid)
    ) {
      return { ok: false, executablePath: '', creationTimeMs: 0 };
    }
    if (process.platform !== 'win32') {
      return { ok: true, executablePath: '', creationTimeMs: Date.now() };
    }

    const winVerified = await verifyShimPipeClientViaWin32(shimPid, proofPipeName, proofNonce);
    if (!winVerified.ok || !winVerified.executablePath) {
      return { ok: false, executablePath: '', creationTimeMs: 0 };
    }
    const exeBase = path.basename(winVerified.executablePath).toLowerCase();
    if (isProtectedSystemOrInfraImage(exeBase, true)) {
      return { ok: false, executablePath: '', creationTimeMs: 0 };
    }
    const actualExeNorm = canonicalizeWinFsPathLower(winVerified.executablePath);
    const expectedShimsDirNorm = canonicalizeWinFsPathLower(this.getExpectedShimsDir());
    const expectedExeNorm = `${expectedShimsDirNorm}\\${command}.exe`;
    if (actualExeNorm !== expectedExeNorm) {
      return { ok: false, executablePath: '', creationTimeMs: 0 };
    }
    return winVerified;
  }

  private handleClientConnection(socket: net.Socket): void {
    if (this.stopped || this.rawSockets.size >= 256) {
      socket.destroy();
      return;
    }
    this.rawSockets.add(socket);
    socket.setEncoding('utf-8');

    const connAbort = new AbortController();
    let ownedSessionId: string | null = null;
    let claimedShimPid: number | null = null;
    let hasAttemptedAcquire = false;
    let buffer = '';
    let lineChain: Promise<void> = Promise.resolve();

    const unauthTimer = setTimeout(() => {
      if (!hasAttemptedAcquire && !socket.destroyed) {
        socket.destroy();
      }
    }, 5000);
    unauthTimer.unref?.();

    const releaseOwnedSession = () => {
      clearTimeout(unauthTimer);
      if (!connAbort.signal.aborted) {
        connAbort.abort(Object.assign(new Error('CLI 终端管道已断开'), { name: 'AbortError' }));
      }
      this.pendingAbortControllers.delete(connAbort);
      this.rawSockets.delete(socket);
      if (claimedShimPid !== null) {
        this.claimedShimPids.delete(claimedShimPid);
        claimedShimPid = null;
      }
      if (ownedSessionId && this.sessions.delete(ownedSessionId)) {
        ownedSessionId = null;
        this.handlers.onSessionsChanged();
      }
    };

    socket.once('close', releaseOwnedSession);
    socket.on('error', () => {
      if (!socket.destroyed) socket.destroy();
    });

    socket.on('data', (chunk: string) => {
      buffer += chunk;
      if (buffer.length > 64 * 1024) {
        socket.destroy();
        return;
      }
      let newlineIdx = buffer.indexOf('\n');
      while (newlineIdx >= 0) {
        const line = buffer.slice(0, newlineIdx).trim();
        buffer = buffer.slice(newlineIdx + 1);
        newlineIdx = buffer.indexOf('\n');
        if (!line) continue;
        lineChain = lineChain
          .then(() =>
            this.handleMessageLine(socket, line, connAbort, {
              markAcquireAttempt: () => {
                if (hasAttemptedAcquire) return false;
                hasAttemptedAcquire = true;
                clearTimeout(unauthTimer);
                return true;
              },
              tryClaimShimPid: (pid) => {
                if (this.claimedShimPids.has(pid)) return false;
                this.claimedShimPids.add(pid);
                claimedShimPid = pid;
                return true;
              },
              releaseShimPidClaim: () => {
                if (claimedShimPid !== null) {
                  this.claimedShimPids.delete(claimedShimPid);
                  claimedShimPid = null;
                }
              },
              setOwnedSessionId: (sid) => {
                ownedSessionId = sid;
              },
              getOwnedSessionId: () => ownedSessionId,
            })
          )
          .catch(() => {
            if (!socket.destroyed) {
              socket.destroy();
            }
          });
      }
    });
  }

  private getAbortReasonText(connAbort: AbortController): string {
    const reason = connAbort.signal.reason;
    if (reason instanceof Error && reason.message) {
      return `已取消启动请求：${reason.message}`;
    }
    if (typeof reason === 'string' && reason.trim()) {
      return `已取消启动请求：${reason.trim()}`;
    }
    return '安全策略或路由状态变更已取消本次启动请求，请重新执行命令';
  }

  private async handleMessageLine(
    socket: net.Socket,
    line: string,
    connAbort: AbortController,
    state: {
      markAcquireAttempt: () => boolean;
      tryClaimShimPid: (pid: number) => boolean;
      releaseShimPidClaim: () => void;
      setOwnedSessionId: (sid: string) => void;
      getOwnedSessionId: () => string | null;
    }
  ): Promise<void> {
    if (socket.destroyed) return;
    if (this.stopped) {
      this.rejectAndCloseSocket(socket, '代理地区卫士已停止，已取消本次启动请求');
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      socket.destroy();
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      socket.destroy();
      return;
    }
    const msg = parsed as Record<string, unknown>;

    const type = typeof msg.type === 'string' ? msg.type : '';
    if (type === 'acquire') {
      if (!state.markAcquireAttempt()) {
        socket.destroy();
        return;
      }
      if (!this.verifyToken(msg.token)) {
        this.rejectAndCloseSocket(socket, 'CLI 会话鉴权令牌无效，请重试或重启代理地区卫士');
        return;
      }

      const command = normalizeCliCommandName(typeof msg.command === 'string' ? msg.command : '');
      const isClaudeCmd = command === 'claude' || command.startsWith('claude-');
      const requestedChannel: PrivateChannelId =
        isClaudeCmd || msg.channel === 'claude' ? 'claude' : 'antigravity';
      const shimPid = Number(msg.shimPid);
      const targetPath = typeof msg.targetPath === 'string' ? msg.targetPath : '';
      const cwd = typeof msg.cwd === 'string' ? msg.cwd : '';
      const settingsPath = typeof msg.settingsPath === 'string' ? msg.settingsPath : '';
      const settingsPaths = Array.isArray(msg.settingsPaths)
        ? msg.settingsPaths.filter((item): item is string => typeof item === 'string')
        : undefined;
      const claudeConfigDir = typeof msg.claudeConfigDir === 'string' ? msg.claudeConfigDir : '';
      const anthropicBaseUrl =
        typeof msg.anthropicBaseUrl === 'string' ? msg.anthropicBaseUrl : '';
      const nodeOptions = typeof msg.nodeOptions === 'string' ? msg.nodeOptions : '';
      const proofPipeName = typeof msg.proofPipeName === 'string' ? msg.proofPipeName : '';
      const proofNonce = typeof msg.proofNonce === 'string' ? msg.proofNonce : '';

      if (!command || !Number.isInteger(shimPid) || shimPid <= 4) {
        this.rejectAndCloseSocket(socket, '无效的 CLI 会话请求参数');
        return;
      }

      if (!state.tryClaimShimPid(shimPid)) {
        this.rejectAndCloseSocket(
          socket,
          'CLI 垫片进程会话已被占用，拒绝重复或伪造连接签发代理租约'
        );
        return;
      }

      this.pendingAbortControllers.add(connAbort);
      let shimIdentity: VerifiedShimClientIdentity;
      try {
        shimIdentity = await this.verifyShimProcessIdentity(
          shimPid,
          command,
          proofPipeName,
          proofNonce
        );
      } finally {
        this.pendingAbortControllers.delete(connAbort);
      }

      if (socket.destroyed) return;
      if (this.stopped || connAbort.signal.aborted) {
        state.releaseShimPidClaim();
        this.rejectAndCloseSocket(socket, this.getAbortReasonText(connAbort));
        return;
      }
      if (!shimIdentity.ok) {
        state.releaseShimPidClaim();
        this.rejectAndCloseSocket(
          socket,
          'CLI 垫片进程路径或管道客户端操作系统身份核验未通过，拒绝签发代理会话租约'
        );
        return;
      }

      this.pendingAbortControllers.add(connAbort);
      let decision: CliLeaseAcquireDecision;
      try {
        decision = await this.handlers.onAcquireLease({
          command,
          channel: requestedChannel,
          shimPid,
          targetPath,
          cwd,
          settingsPath,
          settingsPaths,
          claudeConfigDir,
          anthropicBaseUrl,
          nodeOptions,
          signal: connAbort.signal,
        });
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        decision = { ok: false, error: detail };
      } finally {
        this.pendingAbortControllers.delete(connAbort);
      }

      if (socket.destroyed) return;
      if (this.stopped || connAbort.signal.aborted) {
        state.releaseShimPidClaim();
        this.rejectAndCloseSocket(socket, this.getAbortReasonText(connAbort));
        return;
      }

      if (!decision.ok) {
        state.releaseShimPidClaim();
        this.rejectAndCloseSocket(socket, decision.error);
        return;
      }

      const sessionId = randomUUID();
      const session: ActiveCliSession = {
        sessionId,
        command,
        channel: requestedChannel,
        strict: decision.strict,
        shimPid,
        shimExecutablePath: shimIdentity.executablePath,
        shimCreationTimeMs: shimIdentity.creationTimeMs,
        childPid: null,
        childImageNameLower: null,
        childExecutablePath: null,
        childCreationTimeMs: 0,
        childIsManagedShellWrapper: false,
        hasReportedStarted: false,
        targetPath,
        cwd,
        startedAt: Date.now(),
        socket,
      };
      this.sessions.set(sessionId, session);
      state.setOwnedSessionId(sessionId);
      this.handlers.onSessionsChanged();

      const hostPort = `127.0.0.1:${decision.port}`;
      this.sendJsonLine(socket, {
        ok: true,
        sessionId,
        httpProxy: `http://${hostPort}`,
        socksProxy: `socks5h://${hostPort}`,
        noProxy: 'localhost,127.0.0.1,::1',
        strict: decision.strict,
      });
      return;
    }

    const activeSid = state.getOwnedSessionId();
    if (!activeSid || msg.sessionId !== activeSid) {
      socket.destroy();
      return;
    }
    const activeSession = this.sessions.get(activeSid);
    if (!activeSession) return;

    if (type === 'started') {
      if (activeSession.hasReportedStarted) {
        // 单条会话仅允许上报一次直属子进程
        socket.destroy();
        return;
      }
      activeSession.hasReportedStarted = true;

      const childPid = Number(msg.childPid);
      if (
        !Number.isInteger(childPid) ||
        childPid <= 4 ||
        childPid === process.pid ||
        childPid === process.ppid ||
        childPid === activeSession.shimPid
      ) {
        socket.destroy();
        return;
      }
      if (!isPidAlive(childPid)) {
        // 短生命周期命令（如 --version）在 WMI 核验前已正常退出
        return;
      }

      let queryRes = await queryWin32ProcessDetailsBatch([childPid]);
      if (
        (queryRes.queryFailed || !queryRes.records.get(childPid)) &&
        isPidAlive(childPid) &&
        !socket.destroyed &&
        !this.stopped
      ) {
        await sleep(100);
        queryRes = await queryWin32ProcessDetailsBatch([childPid]);
      }

      if (socket.destroyed || this.stopped || this.sessions.get(activeSid) !== activeSession) {
        return;
      }
      const detail = queryRes.records.get(childPid);
      if (!detail) {
        if (isPidAlive(childPid)) {
          // Fail-Closed：子进程仍存活但无法完成身份核验，立即断开管道触发严格垫片自毁
          socket.destroy();
        }
        return;
      }

      const childExeBase = path.basename(detail.executablePath || '').toLowerCase();
      const cmdLineLower = (detail.commandLine || '').toLowerCase();
      const isDirectChildOfShim = detail.parentPid === activeSession.shimPid;
      const isManagedShellWrapper =
        isDirectChildOfShim &&
        ((childExeBase === 'cmd.exe' && cmdLineLower.includes('/d /s /c')) ||
          (childExeBase === 'powershell.exe' && cmdLineLower.includes('-file ')));

      if (
        !isDirectChildOfShim ||
        !childExeBase ||
        (!isManagedShellWrapper && isProtectedSystemOrInfraImage(childExeBase, true))
      ) {
        socket.destroy();
        return;
      }

      activeSession.childPid = childPid;
      activeSession.childImageNameLower = childExeBase;
      activeSession.childExecutablePath = detail.executablePath || null;
      activeSession.childCreationTimeMs = detail.creationTimeMs || 0;
      activeSession.childIsManagedShellWrapper = isManagedShellWrapper;
      this.handlers.onSessionsChanged();
      return;
    }

    if (type === 'exited') {
      if (this.sessions.delete(activeSid)) {
        this.handlers.onSessionsChanged();
      }
      socket.end();
      return;
    }

    socket.destroy();
  }

  private buildSessionKillTargets(session: ActiveCliSession): PidKillTarget[] {
    const out: PidKillTarget[] = [];
    if (session.childPid && session.childPid > 4 && isPidAlive(session.childPid)) {
      out.push({
        pid: session.childPid,
        label: `${session.command} CLI`,
        ...(session.childImageNameLower
          ? { expectedImageNames: [session.childImageNameLower] }
          : {}),
        ...(session.childExecutablePath
          ? { expectedExecutablePath: session.childExecutablePath }
          : {}),
        expectedParentPid: session.shimPid,
        ...(session.childCreationTimeMs > 0
          ? { maxCreationTimeMs: session.childCreationTimeMs }
          : {}),
        allowManagedShellWrapper: session.childIsManagedShellWrapper,
      });
    }
    if (session.shimPid > 4 && isPidAlive(session.shimPid)) {
      out.push({
        pid: session.shimPid,
        label: `${session.command} CLI`,
        expectedImageNames: [`${session.command}.exe`],
        ...(session.shimExecutablePath
          ? { expectedExecutablePath: session.shimExecutablePath }
          : {}),
        ...(session.shimCreationTimeMs > 0
          ? { maxCreationTimeMs: session.shimCreationTimeMs }
          : {}),
      });
    }
    return out;
  }

  /**
   * 立即终止指定通道的所有活跃 CLI 会话：
   * 1. 通过管道向垫片下发 kill 指令触发 Win32 Job Object 原子终止
   * 2. 双重保险核验 shimPid 与 childPid 是否全部退出，未退出则携带完整进程身份与创建时间约束调用 terminateProcessesByPids 兜底清理
   * 3. 仅当会话关联进程确认全部退出后才从活跃会话表移除（Fail-Closed：未杀净会话继续保留在表内阻断后续高危操作）
   */
  public async terminateChannelSessions(
    channel: PrivateChannelId,
    reason: string
  ): Promise<{
    killedCount: number;
    killedSummary: string[];
    failedPids: number[];
    errorDetail?: string;
  }> {
    if (channel === 'claude') {
      this.abortInFlightAcquires(reason);
    }
    const targets = this.getActiveSessions(channel);
    if (targets.length === 0) {
      return { killedCount: 0, killedSummary: [], failedPids: [] };
    }

    const candidatePids: number[] = [];
    for (const session of targets) {
      if (session.childPid && session.childPid > 4) candidatePids.push(session.childPid);
      if (session.shimPid > 4) candidatePids.push(session.shimPid);
      this.sendJsonLine(session.socket, {
        type: 'kill',
        reason,
      });
    }

    const waitDeadline = Date.now() + 350;
    while (Date.now() < waitDeadline) {
      if (!candidatePids.some((pid) => isPidAlive(pid))) {
        break;
      }
      await sleep(30);
    }

    const stillAliveTargets: PidKillTarget[] = [];
    for (const session of targets) {
      stillAliveTargets.push(...this.buildSessionKillTargets(session));
    }

    let fallbackErrorDetail: string | undefined;
    if (stillAliveTargets.length > 0) {
      const fallbackReport = await terminateProcessesByPids(stillAliveTargets, {
        forbidAntigravity: true,
      });
      fallbackErrorDetail = fallbackReport.errorDetail;
    }

    const killedByCmd = new Map<string, number>();
    const failedPidSet = new Set<number>();
    let killedSessions = 0;

    for (const session of targets) {
      const childAlive = Boolean(
        session.childPid && session.childPid > 4 && isPidAlive(session.childPid)
      );
      const shimAlive = session.shimPid > 4 && isPidAlive(session.shimPid);

      if (!childAlive && !shimAlive) {
        this.sessions.delete(session.sessionId);
        if (!session.socket.destroyed) {
          session.socket.destroy();
        }
        killedSessions++;
        killedByCmd.set(session.command, (killedByCmd.get(session.command) || 0) + 1);
      } else {
        if (childAlive && session.childPid) failedPidSet.add(session.childPid);
        if (shimAlive) failedPidSet.add(session.shimPid);
      }
    }

    this.handlers.onSessionsChanged();

    const failedPids = [...failedPidSet].sort((a, b) => a - b);
    const killedSummary = Array.from(killedByCmd.entries()).map(([cmd, cnt]) =>
      cnt > 1 ? `${cmd} CLI (×${cnt})` : `${cmd} CLI`
    );

    return {
      killedCount: killedSessions,
      killedSummary,
      failedPids,
      errorDetail:
        failedPids.length > 0
          ? fallbackErrorDetail || `部分 CLI 会话进程未能终止 (PID=${failedPids.join(',')})`
          : undefined,
    };
  }

  public stop(terminateStrictClaudeSync = true): void {
    if (this.stopped) return;
    this.stopped = true;

    this.abortInFlightAcquires('代理地区卫士已停止');

    if (this.endpointFilePath && fs.existsSync(this.endpointFilePath)) {
      try {
        fs.rmSync(this.endpointFilePath, { force: true });
      } catch {
        // ignore cleanup failure
      }
    }
    this.endpointFilePath = null;

    const strictPids: number[] = [];
    const expectedImageByPid = new Map<number, Set<string>>();
    for (const session of this.sessions.values()) {
      if (session.strict || session.channel === 'claude') {
        this.sendJsonLine(session.socket, {
          type: 'kill',
          reason: '代理地区卫士已退出，同步关闭受保护的 Claude CLI 会话',
        });
        if (session.childPid && session.childPid > 4) {
          strictPids.push(session.childPid);
          if (session.childImageNameLower) {
            expectedImageByPid.set(session.childPid, new Set([session.childImageNameLower]));
          }
        }
        if (session.shimPid > 4) {
          strictPids.push(session.shimPid);
          expectedImageByPid.set(session.shimPid, new Set([`${session.command}.exe`]));
        }
      }
    }
    this.sessions.clear();
    this.claimedShimPids.clear();

    if (terminateStrictClaudeSync && strictPids.length > 0) {
      terminateVerifiedPidsSync(strictPids, {
        forbidAntigravity: true,
        expectedImageByPid,
      });
    }

    for (const sock of this.rawSockets) {
      if (!sock.destroyed) {
        sock.destroy();
      }
    }
    this.rawSockets.clear();

    if (this.server) {
      const srv = this.server;
      this.server = null;
      try {
        srv.close();
      } catch {
        // ignore
      }
    }
  }
}
