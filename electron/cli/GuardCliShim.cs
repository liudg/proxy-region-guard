using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace ProxyRegionGuard.CliShim {
    [DataContract] internal sealed class ShimPolicyFile {
        [DataMember(Name = "schema")] public int Schema;
        [DataMember(Name = "command")] public string Command;
        [DataMember(Name = "channel")] public string Channel;
        [DataMember(Name = "strict")] public bool Strict;
        [DataMember(Name = "dedicatedPort")] public int DedicatedPort;
        [DataMember(Name = "customDesktopExePath", EmitDefaultValue = false)] public string CustomDesktopExePath;
    }
    [DataContract] internal sealed class SessionEndpointFile {
        [DataMember(Name = "pipeName")] public string PipeName;
        [DataMember(Name = "token")] public string Token;
        [DataMember(Name = "pid")] public int Pid;
    }
    [DataContract] internal sealed class SavedChannelStub { [DataMember(Name = "port")] public int Port; [DataMember(Name = "revision")] public string Revision; }
    [DataContract] internal sealed class RuntimeEndpointStub { [DataMember(Name = "pipePath")] public string PipePath; [DataMember(Name = "secret")] public string Secret; }
    [DataContract] internal sealed class RuntimeLeaseStub {
        [DataMember(Name = "pid")] public int Pid;
        [DataMember(Name = "revision")] public string Revision;
        [DataMember(Name = "executable")] public string Executable;
        [DataMember(Name = "endpoint")] public RuntimeEndpointStub Endpoint;
    }
    [DataContract] internal sealed class MihomoConfigsResponseStub { [DataMember(Name = "mixed-port")] public int MixedPort; [DataMember(Name = "mode")] public string Mode; }
    [DataContract] internal sealed class MihomoRuleItemStub { [DataMember(Name = "payload")] public string Payload; [DataMember(Name = "proxy")] public string Proxy; }
    [DataContract] internal sealed class MihomoRulesResponseStub { [DataMember(Name = "rules")] public MihomoRuleItemStub[] Rules; }

    [DataContract] internal sealed class PipeMessage {
        [DataMember(Name = "type", EmitDefaultValue = false)] public string Type;
        [DataMember(Name = "token", EmitDefaultValue = false)] public string Token;
        [DataMember(Name = "command", EmitDefaultValue = false)] public string Command;
        [DataMember(Name = "channel", EmitDefaultValue = false)] public string Channel;
        [DataMember(Name = "shimPid", EmitDefaultValue = false)] public int ShimPid;
        [DataMember(Name = "childPid", EmitDefaultValue = false)] public int ChildPid;
        [DataMember(Name = "exitCode", EmitDefaultValue = false)] public int ExitCode;
        [DataMember(Name = "targetPath", EmitDefaultValue = false)] public string TargetPath;
        [DataMember(Name = "cwd", EmitDefaultValue = false)] public string Cwd;
        [DataMember(Name = "settingsPath", EmitDefaultValue = false)] public string SettingsPath;
        [DataMember(Name = "settingsPaths", EmitDefaultValue = false)] public string[] SettingsPaths;
        [DataMember(Name = "claudeConfigDir", EmitDefaultValue = false)] public string ClaudeConfigDir;
        [DataMember(Name = "anthropicBaseUrl", EmitDefaultValue = false)] public string AnthropicBaseUrl;
        [DataMember(Name = "nodeOptions", EmitDefaultValue = false)] public string NodeOptions;
        [DataMember(Name = "proofPipeName", EmitDefaultValue = false)] public string ProofPipeName;
        [DataMember(Name = "proofNonce", EmitDefaultValue = false)] public string ProofNonce;
        [DataMember(Name = "sessionId", EmitDefaultValue = false)] public string SessionId;
        [DataMember(Name = "ok")] public bool Ok;
        [DataMember(Name = "error", EmitDefaultValue = false)] public string Error;
        [DataMember(Name = "reason", EmitDefaultValue = false)] public string Reason;
        [DataMember(Name = "httpProxy", EmitDefaultValue = false)] public string HttpProxy;
        [DataMember(Name = "socksProxy", EmitDefaultValue = false)] public string SocksProxy;
        [DataMember(Name = "noProxy", EmitDefaultValue = false)] public string NoProxy;
        [DataMember(Name = "strict")] public bool Strict;
    }

    [DataContract] internal sealed class HelperRegQueryItem {
        [DataMember(Name = "hive")] public string Hive;
        [DataMember(Name = "subKey")] public string SubKey;
        [DataMember(Name = "valueName", EmitDefaultValue = false)] public string ValueName;
        [DataMember(Name = "noExpand", EmitDefaultValue = false)] public bool NoExpand;
    }
    [DataContract] internal sealed class HelperKeyVal { [DataMember(Name = "k")] public string K; [DataMember(Name = "v")] public string V; }
    [DataContract] internal sealed class HelperRegResultItem {
        [DataMember(Name = "found")] public bool Found;
        [DataMember(Name = "value", EmitDefaultValue = false)] public string Value;
        [DataMember(Name = "values", EmitDefaultValue = false)] public HelperKeyVal[] Values;
        [DataMember(Name = "error", EmitDefaultValue = false)] public string Error;
    }
    [DataContract] internal sealed class HelperProcEntry { [DataMember(Name = "pid")] public int Pid; [DataMember(Name = "ppid")] public int Ppid; [DataMember(Name = "name")] public string Name; }
    [DataContract] internal sealed class HelperProcDetail {
        [DataMember(Name = "pid")] public int Pid; [DataMember(Name = "ppid")] public int Ppid;
        [DataMember(Name = "exe")] public string Exe; [DataMember(Name = "cmd")] public string Cmd; [DataMember(Name = "createdMs")] public long CreatedMs;
    }
    [DataContract] internal sealed class HelperRequest {
        [DataMember(Name = "id")] public int Id;
        [DataMember(Name = "op")] public string Op;
        [DataMember(Name = "pids", EmitDefaultValue = false)] public int[] Pids;
        [DataMember(Name = "port", EmitDefaultValue = false)] public int Port;
        [DataMember(Name = "shimPid", EmitDefaultValue = false)] public int ShimPid;
        [DataMember(Name = "proofPipeName", EmitDefaultValue = false)] public string ProofPipeName;
        [DataMember(Name = "proofNonce", EmitDefaultValue = false)] public string ProofNonce;
        [DataMember(Name = "regQueries", EmitDefaultValue = false)] public HelperRegQueryItem[] RegQueries;
        [DataMember(Name = "shimsDir", EmitDefaultValue = false)] public string ShimsDir;
        [DataMember(Name = "wantUser", EmitDefaultValue = false)] public bool WantUser;
        [DataMember(Name = "regSubKey", EmitDefaultValue = false)] public string RegSubKey;
        [DataMember(Name = "cleanupSys", EmitDefaultValue = false)] public bool CleanupSys;
        [DataMember(Name = "skipBroadcast", EmitDefaultValue = false)] public bool SkipBroadcast;
        [DataMember(Name = "targetPid", EmitDefaultValue = false)] public uint TargetPid;
        [DataMember(Name = "iconUid", EmitDefaultValue = false)] public uint IconUid;
        [DataMember(Name = "tip", EmitDefaultValue = false)] public string Tip;
    }
    [DataContract] internal sealed class HelperResponse {
        [DataMember(Name = "id")] public int Id;
        [DataMember(Name = "ok")] public bool Ok;
        [DataMember(Name = "error", EmitDefaultValue = false)] public string Error;
        [DataMember(Name = "procs", EmitDefaultValue = false)] public HelperProcEntry[] Procs;
        [DataMember(Name = "details", EmitDefaultValue = false)] public HelperProcDetail[] Details;
        [DataMember(Name = "pids", EmitDefaultValue = false)] public int[] Pids;
        [DataMember(Name = "verified", EmitDefaultValue = false)] public bool Verified;
        [DataMember(Name = "exe", EmitDefaultValue = false)] public string Exe;
        [DataMember(Name = "createdMs", EmitDefaultValue = false)] public long CreatedMs;
        [DataMember(Name = "regResults", EmitDefaultValue = false)] public HelperRegResultItem[] RegResults;
        [DataMember(Name = "userRegistered", EmitDefaultValue = false)] public bool UserRegistered;
        [DataMember(Name = "mergedExpandedPath", EmitDefaultValue = false)] public string MergedExpandedPath;
        [DataMember(Name = "trayResult", EmitDefaultValue = false)] public string TrayResult;
    }

    internal static class Program {
        private const uint CREATE_SUSPENDED = 0x00000004, CREATE_UNICODE_ENVIRONMENT = 0x00000400, INFINITE = 0xFFFFFFFF, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const int STARTF_USESTDHANDLES = 0x00000100, STD_INPUT_HANDLE = -10, STD_OUTPUT_HANDLE = -11, STD_ERROR_HANDLE = -12;
        private const int JobObjectExtendedLimitInformation = 9, CTRL_C_EVENT = 0, CTRL_BREAK_EVENT = 1, UOI_NAME = 2;
        private const uint FILE_SHARE_ALL = 0x07, OPEN_EXISTING = 3, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000, TH32CS_SNAPPROCESS = 0x00000002;
        private const int AF_INET = 2, AF_INET6 = 23, TCP_TABLE_OWNER_PID_LISTENER = 3, ProcessCommandLineInformation = 60;
        private const uint NIM_MODIFY = 0x01, NIF_TIP = 0x04, SMTO_ABORTIFHUNG = 0x02, DESKTOP_READOBJECTS = 0x01, WM_SETTINGCHANGE = 0x001A;
        private const long FILETIME_UNIX_EPOCH_TICKS = 116444736000000000L;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1), HWND_BROADCAST = new IntPtr(0xffff);

        private delegate bool ConsoleCtrlDelegate(int ctrlType);
        private static ConsoleCtrlDelegate s_ctrlHandler;
        private static volatile bool s_childExited, s_terminatedByGuard;

        [StructLayout(LayoutKind.Sequential)] private struct STARTUPINFO {
            public int cb; public IntPtr lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }
        [StructLayout(LayoutKind.Sequential)] private struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
        [StructLayout(LayoutKind.Sequential)] private struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit;
            public UIntPtr Affinity; public uint PriorityClass, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)] private struct IO_COUNTERS { public ulong ReadOp, WriteOp, OtherOp, ReadBytes, WriteBytes, OtherBytes; }
        [StructLayout(LayoutKind.Sequential)] private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }
        [StructLayout(LayoutKind.Sequential)] private struct MIB_TCPROW_OWNER_PID { public uint state, localAddr, localPort, remoteAddr, remotePort, owningPid; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct PROCESSENTRY32W {
            public uint dwSize, cntUsage, th32ProcessID; public UIntPtr th32DefaultHeapID;
            public uint th32ModuleID, cntThreads, th32ParentProcessID; public int pcPriClassBase; public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
        }
        [StructLayout(LayoutKind.Sequential)] private struct UNICODE_STRING { public ushort Length, MaximumLength; public IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct NOTIFYICONDATAW {
            public uint cbSize; public IntPtr hWnd; public uint uID, uFlags, uCallbackMessage; public IntPtr hIcon;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szTip;
            public uint dwState, dwStateMask;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szInfo;
            public uint uTimeoutOrVersion;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string szInfoTitle;
            public uint dwInfoFlags; public Guid guidItem; public IntPtr hBalloonIcon;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr GetCommandLineW();
        [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CommandLineToArgvW(string lpCmdLine, out int pNumArgs);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr LocalFree(IntPtr hMem);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr GetEnvironmentStringsW();
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool FreeEnvironmentStringsW(IntPtr block);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern uint GetFinalPathNameByHandleW(IntPtr hFile, StringBuilder path, uint cch, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageNameW(IntPtr hProc, uint flags, StringBuilder exe, ref uint size);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetProcessTimes(IntPtr hProc, out long creation, out long exit, out long kernel, out long user);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverPid);
        [DllImport("ntdll.dll")] private static extern int NtQueryInformationProcess(IntPtr hProc, int infoClass, IntPtr info, uint infoLen, out uint retLen);
        [DllImport("iphlpapi.dll", SetLastError = true)] private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pSec, IntPtr tSec, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateJobObjectW(IntPtr attr, string name);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(IntPtr hJob, int cls, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int len);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProc);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateJobObject(IntPtr hJob, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(IntPtr hProc, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr hThread);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr hHandle, uint ms);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr hProc, out uint code);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr hObj);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr GetStdHandle(int nStdHandle);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handler, bool add);
        [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowW(string cls, IntPtr wnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, IntPtr wnd);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern uint RegisterWindowMessageW(string msg);
        [DllImport("user32.dll")] private static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, uint flags, uint timeout, out IntPtr result);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, IntPtr wParam, string lParam, uint flags, uint timeout, out IntPtr result);
        [DllImport("user32.dll")] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
        [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr hDesk);
        [DllImport("user32.dll")] private static extern IntPtr GetThreadDesktop(uint threadId);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool GetUserObjectInformationW(IntPtr hObj, int idx, StringBuilder info, uint len, out uint needed);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern bool Shell_NotifyIconW(uint msg, ref NOTIFYICONDATAW data);

        private static readonly DataContractJsonSerializer s_helperReqSer = new DataContractJsonSerializer(typeof(HelperRequest));
        private static readonly DataContractJsonSerializer s_helperRespSer = new DataContractJsonSerializer(typeof(HelperResponse));
        private static readonly DataContractJsonSerializer s_pipeMsgSer = new DataContractJsonSerializer(typeof(PipeMessage));

        private static DataContractJsonSerializer GetSerializer(Type t) {
            if (t == typeof(HelperRequest)) return s_helperReqSer;
            if (t == typeof(HelperResponse)) return s_helperRespSer;
            if (t == typeof(PipeMessage)) return s_pipeMsgSer;
            return new DataContractJsonSerializer(t);
        }
        private static T DeserializeJson<T>(string json) where T : class {
            if (String.IsNullOrWhiteSpace(json)) return null;
            using (MemoryStream ms = new MemoryStream(Encoding.UTF8.GetBytes(json))) return GetSerializer(typeof(T)).ReadObject(ms) as T;
        }
        private static string SerializeJson<T>(T value) {
            using (MemoryStream ms = new MemoryStream()) { GetSerializer(typeof(T)).WriteObject(ms, value); return Encoding.UTF8.GetString(ms.ToArray()); }
        }

        // ==================== Win32 Native Helper Daemon ====================

        private static List<HelperProcEntry> SnapshotProcesses(out Dictionary<int, int> ppidByPid) {
            ppidByPid = new Dictionary<int, int>(512);
            List<HelperProcEntry> list = new List<HelperProcEntry>(512);
            IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == INVALID_HANDLE_VALUE) throw new InvalidOperationException("CreateToolhelp32Snapshot failed: " + Marshal.GetLastWin32Error());
            try {
                PROCESSENTRY32W pe = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W)) };
                if (Process32FirstW(snap, ref pe)) {
                    do {
                        int pid = unchecked((int)pe.th32ProcessID), ppid = unchecked((int)pe.th32ParentProcessID);
                        if (pid > 4 && !String.IsNullOrEmpty(pe.szExeFile)) { ppidByPid[pid] = ppid; list.Add(new HelperProcEntry { Pid = pid, Ppid = ppid, Name = pe.szExeFile }); }
                    } while (Process32NextW(snap, ref pe));
                }
            } finally { CloseHandle(snap); }
            return list;
        }

        private static string QueryProcessCommandLineNt(IntPtr hProc) {
            uint size = 4096, needed = 0;
            IntPtr buf = Marshal.AllocHGlobal((int)size);
            try {
                int status = NtQueryInformationProcess(hProc, ProcessCommandLineInformation, buf, size, out needed);
                if (status != 0 && needed > size && needed <= 1024 * 1024) {
                    Marshal.FreeHGlobal(buf); size = needed + 64; buf = Marshal.AllocHGlobal((int)size);
                    status = NtQueryInformationProcess(hProc, ProcessCommandLineInformation, buf, size, out needed);
                }
                if (status != 0) return "";
                UNICODE_STRING us = (UNICODE_STRING)Marshal.PtrToStructure(buf, typeof(UNICODE_STRING));
                return (us.Buffer == IntPtr.Zero || us.Length == 0) ? "" : (Marshal.PtrToStringUni(us.Buffer, us.Length / 2) ?? "");
            } catch { return ""; } finally { Marshal.FreeHGlobal(buf); }
        }

        private static long QueryProcessCreationTimeMs(IntPtr hProc) {
            long creation, exit, kernel, user;
            return (!GetProcessTimes(hProc, out creation, out exit, out kernel, out user) || creation <= FILETIME_UNIX_EPOCH_TICKS) ? 0L : (creation - FILETIME_UNIX_EPOCH_TICKS) / 10000L;
        }

        private static HelperProcDetail[] QueryProcessDetailsBatch(int[] pids) {
            if (pids == null || pids.Length == 0) return new HelperProcDetail[0];
            Dictionary<int, int> ppidMap;
            SnapshotProcesses(out ppidMap);
            List<HelperProcDetail> results = new List<HelperProcDetail>(pids.Length);
            HashSet<int> seen = new HashSet<int>();
            for (int i = 0; i < pids.Length; i++) {
                int pid = pids[i], ppid;
                if (pid <= 4 || !seen.Add(pid)) continue;
                bool inSnap = ppidMap.TryGetValue(pid, out ppid);
                IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (hProc == IntPtr.Zero) { if (inSnap) results.Add(new HelperProcDetail { Pid = pid, Ppid = ppid, Exe = "", Cmd = "", CreatedMs = 0 }); continue; }
                try {
                    results.Add(new HelperProcDetail {
                        Pid = pid, Ppid = ppid, Exe = QueryProcessImagePathFromHandle(hProc),
                        Cmd = QueryProcessCommandLineNt(hProc), CreatedMs = QueryProcessCreationTimeMs(hProc)
                    });
                } finally { CloseHandle(hProc); }
            }
            return results.ToArray();
        }

        private static void ScanExtendedTcpListeners(int af, Action<IntPtr, int> onTable) {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (size <= 0) return;
            for (int attempt = 0; attempt < 4; attempt++) {
                int alloc = size + 1024;
                IntPtr buf = Marshal.AllocHGlobal(alloc);
                try {
                    size = alloc;
                    uint rc = GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
                    if (rc == 0) { onTable(buf, Marshal.ReadInt32(buf)); return; }
                    if (rc != 122 || size <= 0) return;
                } finally { Marshal.FreeHGlobal(buf); }
            }
        }

        private static int[] GetLocalTcpPortOwnerPids(int port) {
            if (port <= 0 || port > 65535) return new int[0];
            List<int> exactLoopback = new List<int>(), wildcard = new List<int>();
            ScanExtendedTcpListeners(AF_INET, delegate(IntPtr buf, int count) {
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                long p = buf.ToInt64() + 4;
                for (int i = 0; i < count; i++, p += rowSize) {
                    MIB_TCPROW_OWNER_PID r = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(new IntPtr(p), typeof(MIB_TCPROW_OWNER_PID));
                    if ((int)(((r.localPort & 0xFF) << 8) | ((r.localPort >> 8) & 0xFF)) != port) continue;
                    int owner = unchecked((int)r.owningPid);
                    if (owner <= 0) continue;
                    if (r.localAddr == 0x0100007FU) { if (!exactLoopback.Contains(owner)) exactLoopback.Add(owner); }
                    else if (r.localAddr == 0U) { if (!wildcard.Contains(owner)) wildcard.Add(owner); }
                }
            });
            ScanExtendedTcpListeners(AF_INET6, delegate(IntPtr buf, int count) {
                long baseOff = buf.ToInt64() + 4;
                for (int i = 0; i < count; i++) {
                    IntPtr rp = new IntPtr(baseOff + (long)i * 56L);
                    uint rawPort = unchecked((uint)Marshal.ReadInt32(rp, 20));
                    if ((int)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF)) != port) continue;
                    bool allZero = true;
                    for (int b = 0; b < 16; b++) if (Marshal.ReadByte(rp, b) != 0) { allZero = false; break; }
                    if (allZero) { int owner = Marshal.ReadInt32(rp, 52); if (owner > 0 && !wildcard.Contains(owner)) wildcard.Add(owner); }
                }
            });
            return (exactLoopback.Count > 0 ? exactLoopback : wildcard).ToArray();
        }

        private static void VerifyPipeProofHelper(HelperRequest req, HelperResponse resp) {
            if (req.ShimPid <= 4 || String.IsNullOrEmpty(req.ProofPipeName) || String.IsNullOrEmpty(req.ProofNonce)) return;
            uint ownerPid = 0; string nonce = "";
            using (NamedPipeClientStream cli = new NamedPipeClientStream(".", req.ProofPipeName, PipeDirection.InOut)) {
                cli.Connect(1500);
                if (!GetNamedPipeServerProcessId(cli.SafePipeHandle, out ownerPid)) return;
                using (StreamReader sr = new StreamReader(cli, Encoding.ASCII, false, 256, true)) nonce = sr.ReadLine() ?? "";
            }
            if (ownerPid != unchecked((uint)req.ShimPid) || !String.Equals(nonce, req.ProofNonce, StringComparison.Ordinal)) return;
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, req.ShimPid);
            if (hProc == IntPtr.Zero) return;
            try {
                string exe = QueryProcessImagePathFromHandle(hProc);
                if (!String.IsNullOrEmpty(exe)) { resp.Verified = true; resp.Exe = exe; resp.CreatedMs = QueryProcessCreationTimeMs(hProc); }
            } finally { CloseHandle(hProc); }
        }

        private static string FormatRegValue(object val) {
            if (val == null) return null;
            if (val is int) return ((int)val).ToString();
            if (val is long) return ((long)val).ToString();
            return (val is string[]) ? String.Join("\0", (string[])val) : val.ToString();
        }

        private static HelperRegResultItem[] ExecuteRegQueries(HelperRegQueryItem[] queries) {
            if (queries == null || queries.Length == 0) return new HelperRegResultItem[0];
            HelperRegResultItem[] outArr = new HelperRegResultItem[queries.Length];
            for (int i = 0; i < queries.Length; i++) {
                HelperRegQueryItem q = queries[i];
                HelperRegResultItem item = new HelperRegResultItem();
                outArr[i] = item;
                if (q == null || String.IsNullOrWhiteSpace(q.SubKey)) { item.Error = "Invalid subKey"; continue; }
                try {
                    RegistryKey root = String.Equals(q.Hive, "HKLM", StringComparison.OrdinalIgnoreCase) ? Registry.LocalMachine : Registry.CurrentUser;
                    using (RegistryKey sk = root.OpenSubKey(q.SubKey, false)) {
                        if (sk == null) { item.Found = false; item.Error = "Key not found"; continue; }
                        RegistryValueOptions opts = q.NoExpand ? RegistryValueOptions.DoNotExpandEnvironmentNames : RegistryValueOptions.None;
                        if (!String.IsNullOrEmpty(q.ValueName)) {
                            object v = sk.GetValue(q.ValueName, null, opts);
                            if (v == null) { item.Found = false; item.Error = "Value not found"; } else { item.Found = true; item.Value = FormatRegValue(v); }
                        } else {
                            string[] names = sk.GetValueNames();
                            List<HelperKeyVal> kvs = new List<HelperKeyVal>(names.Length);
                            for (int n = 0; n < names.Length; n++) { object v = sk.GetValue(names[n], null, opts); if (v != null) kvs.Add(new HelperKeyVal { K = names[n], V = FormatRegValue(v) }); }
                            item.Found = true; item.Values = kvs.ToArray();
                        }
                    }
                } catch (Exception ex) { item.Found = false; item.Error = ex.Message; }
            }
            return outArr;
        }

        private static bool PathListContainsDir(string rawPath, string normDir) {
            string[] parts = (rawPath ?? "").Split(';');
            for (int i = 0; i < parts.Length; i++)
                if (String.Equals(parts[i].Trim().Trim('"').TrimEnd('\\'), normDir, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool UpdateRegistryPathKey(RegistryKey hive, string subKey, string normShimsDir, bool wantInclude) {
            using (RegistryKey k = hive.CreateSubKey(subKey)) {
                if (k == null) throw new InvalidOperationException("Cannot open registry key: " + subKey);
                string raw = (k.GetValue("Path", "", RegistryValueOptions.DoNotExpandEnvironmentNames) ?? "").ToString();
                string[] parts = raw.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                List<string> filtered = new List<string>(parts.Length + 1);
                for (int i = 0; i < parts.Length; i++) {
                    if (parts[i].Trim().Length > 0 && !String.Equals(parts[i].Trim().Trim('"').TrimEnd('\\'), normShimsDir, StringComparison.OrdinalIgnoreCase))
                        filtered.Add(parts[i]);
                }
                if (wantInclude) filtered.Insert(0, normShimsDir);
                string nextRaw = String.Join(";", filtered.ToArray());
                if (String.Equals(raw, nextRaw, StringComparison.Ordinal)) return false;
                RegistryValueKind kind = RegistryValueKind.ExpandString;
                try { if (k.GetValueKind("Path") == RegistryValueKind.String && nextRaw.IndexOf('%') < 0) kind = RegistryValueKind.String; } catch { }
                k.SetValue("Path", nextRaw, kind);
                return true;
            }
        }

        private static void ExecuteRegPathSync(HelperRequest req, HelperResponse resp) {
            string shimsDir = Path.GetFullPath(req.ShimsDir).TrimEnd('\\');
            string subKey = String.IsNullOrEmpty(req.RegSubKey) ? "Environment" : req.RegSubKey;
            bool changed = UpdateRegistryPathKey(Registry.CurrentUser, subKey, shimsDir, req.WantUser);
            const string sysKeyPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
            if (req.CleanupSys) {
                try {
                    bool hasLegacy = false;
                    using (RegistryKey sk = Registry.LocalMachine.OpenSubKey(sysKeyPath, false))
                        if (sk != null) hasLegacy = PathListContainsDir((sk.GetValue("Path", "", RegistryValueOptions.DoNotExpandEnvironmentNames) ?? "").ToString(), shimsDir);
                    if (hasLegacy && UpdateRegistryPathKey(Registry.LocalMachine, sysKeyPath, shimsDir, false)) changed = true;
                } catch { }
            }
            if (changed && !req.SkipBroadcast) { IntPtr res; SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, IntPtr.Zero, "Environment", SMTO_ABORTIFHUNG, 1500, out res); }
            string sysExp = "", usrExp = "";
            try { using (RegistryKey sk = Registry.LocalMachine.OpenSubKey(sysKeyPath, false)) if (sk != null) sysExp = (sk.GetValue("Path", "") ?? "").ToString(); } catch { }
            try { using (RegistryKey uk = Registry.CurrentUser.OpenSubKey(subKey, false)) if (uk != null) usrExp = (uk.GetValue("Path", "") ?? "").ToString(); } catch { }
            resp.UserRegistered = req.WantUser;
            resp.MergedExpandedPath = String.IsNullOrWhiteSpace(sysExp) ? usrExp : (String.IsNullOrWhiteSpace(usrExp) ? sysExp : (sysExp + ";" + usrExp));
        }

        private static bool CheckIsShimsInUserPath(string rawShimsDir, string rawSubKey) {
            string shimsDir = Path.GetFullPath(rawShimsDir).TrimEnd('\\');
            using (RegistryKey uk = Registry.CurrentUser.OpenSubKey(String.IsNullOrEmpty(rawSubKey) ? "Environment" : rawSubKey, false))
                return uk != null && PathListContainsDir((uk.GetValue("Path", "", RegistryValueOptions.DoNotExpandEnvironmentNames) ?? "").ToString(), shimsDir);
        }

        private static string ReadDesktopName(IntPtr hDesk) {
            if (hDesk == IntPtr.Zero) return "";
            StringBuilder sb = new StringBuilder(128); uint needed;
            return GetUserObjectInformationW(hDesk, UOI_NAME, sb, (uint)(sb.Capacity * 2), out needed) ? sb.ToString() : "";
        }

        private static string ProbeAndHealTray(uint targetPid, uint iconUid, string rawTip) {
            string tip = rawTip ?? "";
            if (tip.Length > 127) { int len = Char.IsHighSurrogate(tip[126]) ? 126 : 127; tip = tip.Substring(0, len); }
            bool interactive = false;
            if (String.Equals(ReadDesktopName(GetThreadDesktop(GetCurrentThreadId())), "Default", StringComparison.OrdinalIgnoreCase)) {
                IntPtr hIn = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
                if (hIn != IntPtr.Zero) { try { interactive = String.Equals(ReadDesktopName(hIn), "Default", StringComparison.OrdinalIgnoreCase); } finally { CloseDesktop(hIn); } }
            }
            string deskFlag = interactive ? "1" : "0";
            IntPtr hostHwnd = IntPtr.Zero, cur = IntPtr.Zero;
            for (int i = 0; i < 4096; i++) {
                cur = FindWindowExW(IntPtr.Zero, cur, "Electron_NotifyIconHostWindow", IntPtr.Zero);
                if (cur == IntPtr.Zero) break;
                uint wpid; GetWindowThreadProcessId(cur, out wpid);
                if (wpid == targetPid) { hostHwnd = cur; break; }
            }
            bool hostFound = hostHwnd != IntPtr.Zero;
            IntPtr shellTray = FindWindowW("Shell_TrayWnd", IntPtr.Zero);
            if (shellTray == IntPtr.Zero) return deskFlag + "|0|0|0|" + (hostFound ? "1" : "0") + "|0|0";
            uint explorerPid; GetWindowThreadProcessId(shellTray, out explorerPid);
            if (!hostFound) return deskFlag + "|1|" + explorerPid + "|" + shellTray.ToInt64() + "|0|0|0";

            NOTIFYICONDATAW nid = new NOTIFYICONDATAW { cbSize = (uint)Marshal.SizeOf(typeof(NOTIFYICONDATAW)), hWnd = hostHwnd, uID = iconUid, uFlags = NIF_TIP, szTip = tip };
            if (Shell_NotifyIconW(NIM_MODIFY, ref nid)) return deskFlag + "|1|" + explorerPid + "|" + shellTray.ToInt64() + "|1|1|0";
            uint wm = RegisterWindowMessageW("TaskbarCreated");
            if (wm != 0) { IntPtr unused; SendMessageTimeoutW(hostHwnd, wm, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 3000, out unused); }
            return deskFlag + "|1|" + explorerPid + "|" + shellTray.ToInt64() + "|1|" + (Shell_NotifyIconW(NIM_MODIFY, ref nid) ? "1|1" : "0|0");
        }

        private static HelperResponse DispatchHelperRequest(HelperRequest req) {
            HelperResponse resp = new HelperResponse { Id = req.Id, Ok = true };
            try {
                switch (req.Op) {
                    case "procs": { Dictionary<int, int> d; resp.Procs = SnapshotProcesses(out d).ToArray(); break; }
                    case "procDetails": resp.Details = QueryProcessDetailsBatch(req.Pids); break;
                    case "portOwners": resp.Pids = GetLocalTcpPortOwnerPids(req.Port); break;
                    case "verifyPipeProof": VerifyPipeProofHelper(req, resp); break;
                    case "regRead": resp.RegResults = ExecuteRegQueries(req.RegQueries); break;
                    case "regPathSync": ExecuteRegPathSync(req, resp); break;
                    case "regPathCheck": resp.UserRegistered = CheckIsShimsInUserPath(req.ShimsDir, req.RegSubKey); break;
                    case "trayProbe": resp.TrayResult = ProbeAndHealTray(req.TargetPid, req.IconUid, req.Tip); break;
                    default: resp.Ok = false; resp.Error = "Unknown op: " + req.Op; break;
                }
            } catch (Exception ex) { resp.Ok = false; resp.Error = ex.Message; }
            return resp;
        }

        private static int RunWin32HelperLoop() {
            UTF8Encoding utf8 = new UTF8Encoding(false);
            Console.InputEncoding = utf8; Console.OutputEncoding = utf8;
            object outLock = new object();
            while (true) {
                string line;
                try { line = Console.In.ReadLine(); } catch { break; }
                if (line == null) break;
                if (line.Length == 0) continue;
                string rawLine = line;
                ThreadPool.QueueUserWorkItem(delegate(object _) {
                    HelperRequest req;
                    try { req = DeserializeJson<HelperRequest>(rawLine); }
                    catch (Exception ex) {
                        lock (outLock) { Console.Out.WriteLine(SerializeJson(new HelperResponse { Id = 0, Ok = false, Error = ex.Message })); Console.Out.Flush(); }
                        return;
                    }
                    if (req == null) return;
                    string json = SerializeJson(DispatchHelperRequest(req));
                    lock (outLock) { Console.Out.WriteLine(json); Console.Out.Flush(); }
                });
            }
            Environment.Exit(0);
            return 0;
        }

        // ==================== CLI Shim Core ====================

        private static void WriteGuardError(string message) {
            try { Console.Error.WriteLine("[代理地区卫士] " + message); Console.Error.Flush(); } catch { }
        }
        private static void WriteGuardErrorBounded(string message, int timeoutMs) {
            try {
                ManualResetEventSlim done = new ManualResetEventSlim(false);
                Thread t = new Thread(delegate() { try { Console.Error.WriteLine(); Console.Error.WriteLine("[代理地区卫士] " + message); Console.Error.Flush(); } catch { } finally { done.Set(); } });
                t.IsBackground = true; t.Start(); done.Wait(timeoutMs);
            } catch { }
        }

        private static string ResolveFinalCanonicalPath(string rawPath) {
            if (String.IsNullOrWhiteSpace(rawPath)) return "";
            string trimmed = rawPath.Trim().Trim('"');
            if (trimmed.Length == 0) return "";
            if (trimmed.IndexOf('%') >= 0) { trimmed = Environment.ExpandEnvironmentVariables(trimmed); if (trimmed.IndexOf('%') >= 0) return ""; }
            try {
                if (!Path.IsPathRooted(trimmed)) return "";
                if (trimmed.Length >= 2 && trimmed[1] == ':' && (trimmed.Length == 2 || (trimmed[2] != '\\' && trimmed[2] != '/'))) return "";
                string full = Path.GetFullPath(trimmed);
                IntPtr handle = CreateFileW(full, 0, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
                if (handle != IntPtr.Zero && handle != INVALID_HANDLE_VALUE) {
                    try {
                        StringBuilder sb = new StringBuilder(1024);
                        uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
                        if (len > sb.Capacity) { sb = new StringBuilder((int)len + 4); len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0); }
                        if (len > 0 && len < sb.Capacity) {
                            string res = sb.ToString();
                            if (res.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) res = @"\\" + res.Substring(8);
                            else if (res.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase)) res = res.Substring(4);
                            return res.TrimEnd('\\', '/');
                        }
                    } finally { CloseHandle(handle); }
                }
                return full.TrimEnd('\\', '/');
            } catch { return ""; }
        }

        private static bool IsClaudeDesktopGuiPath(string candidatePath, string customDesktopExePath) {
            if (!String.IsNullOrWhiteSpace(customDesktopExePath)) {
                string normCustom = ResolveFinalCanonicalPath(customDesktopExePath);
                if (normCustom.Length > 0 && String.Equals(normCustom, ResolveFinalCanonicalPath(candidatePath), StringComparison.OrdinalIgnoreCase)) return true;
            }
            string lower = candidatePath.Replace('/', '\\').ToLowerInvariant();
            return Path.GetFileName(lower) == "claude-desktop.exe" || lower.Contains("\\anthropicclaude\\") ||
                   lower.Contains("\\windowsapps\\claude_") || (lower.Contains("\\programs\\claude\\") && !lower.Contains("claude-code"));
        }

        private static string ResolveRealExecutable(string cmdName, string shimsDir, string selfExePath, bool isClaudeStrict, string customDesktopExePath, string[] allowedExts) {
            string normShims = ResolveFinalCanonicalPath(shimsDir), normSelf = ResolveFinalCanonicalPath(selfExePath);
            string[] dirs = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            string[] exts = allowedExts ?? new string[] { ".exe", ".com", ".cmd", ".bat", ".ps1" };
            for (int i = 0; i < dirs.Length; i++) {
                string rawDir = dirs[i].Trim().Trim('"');
                if (rawDir.Length == 0) continue;
                if (rawDir.IndexOf('%') >= 0) { rawDir = Environment.ExpandEnvironmentVariables(rawDir); if (rawDir.IndexOf('%') >= 0) continue; }
                string trimmedDir = rawDir.TrimEnd('\\', '/');
                if (normShims.Length > 0 && String.Equals(trimmedDir, normShims, StringComparison.OrdinalIgnoreCase)) continue;
                for (int e = 0; e < exts.Length; e++) {
                    string candidate;
                    try { candidate = Path.Combine(trimmedDir, cmdName + exts[e]); } catch { continue; }
                    if (!File.Exists(candidate)) continue;
                    string canon = ResolveFinalCanonicalPath(candidate);
                    if (canon.Length == 0) continue;
                    if (normSelf.Length > 0 && String.Equals(canon, normSelf, StringComparison.OrdinalIgnoreCase)) continue;
                    if (normShims.Length > 0 && (String.Equals(Path.GetDirectoryName(canon) ?? "", normShims, StringComparison.OrdinalIgnoreCase) || canon.StartsWith(normShims + "\\", StringComparison.OrdinalIgnoreCase))) continue;
                    if (isClaudeStrict && IsClaudeDesktopGuiPath(canon, customDesktopExePath)) continue;
                    return canon;
                }
            }
            return null;
        }

        private static string[] ParseCommandLineArgs(string rawCmdLine) {
            if (String.IsNullOrEmpty(rawCmdLine)) return new string[0];
            int argc; IntPtr argvPtr = CommandLineToArgvW(rawCmdLine, out argc);
            if (argvPtr == IntPtr.Zero) return new string[0];
            try {
                string[] result = new string[argc];
                for (int i = 0; i < argc; i++) result[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argvPtr, i * IntPtr.Size)) ?? "";
                return result;
            } finally { LocalFree(argvPtr); }
        }

        private static string ExtractRawArgumentsTail(string rawCmdLine) {
            if (String.IsNullOrEmpty(rawCmdLine)) return "";
            int idx = 0, len = rawCmdLine.Length;
            while (idx < len && Char.IsWhiteSpace(rawCmdLine[idx])) idx++;
            bool inQuotes = false;
            while (idx < len) {
                char c = rawCmdLine[idx];
                if (c == '"') { inQuotes = !inQuotes; idx++; continue; }
                if (!inQuotes && Char.IsWhiteSpace(c)) break;
                idx++;
            }
            if (idx >= len) return "";
            string tail = rawCmdLine.Substring(idx);
            return (tail.Length > 0 && !Char.IsWhiteSpace(tail[0])) ? (" " + tail) : tail;
        }

        private static string[] ExtractAllSettingsArgs(string[] argv) {
            if (argv == null || argv.Length <= 1) return new string[0];
            List<string> results = new List<string>();
            for (int i = 1; i < argv.Length; i++) {
                string a = argv[i] ?? "";
                if (a == "--settings" && i + 1 < argv.Length) results.Add(argv[++i] ?? "");
                else if (a.StartsWith("--settings=", StringComparison.Ordinal)) results.Add(a.Substring(11));
            }
            return results.ToArray();
        }

        private static bool IsLoopbackEndpointUrl(string rawUrl) {
            if (String.IsNullOrWhiteSpace(rawUrl)) return false;
            string c = rawUrl.Trim();
            if (!c.Contains("://")) c = "http://" + c;
            Uri parsed;
            if (!Uri.TryCreate(c, UriKind.Absolute, out parsed)) return false;
            string h = (parsed.Host ?? "").Trim('[', ']').ToLowerInvariant();
            return h == "localhost" || h == "localhost." || h.EndsWith(".localhost") || h.EndsWith(".localhost.") ||
                   h == "127.0.0.1" || h.StartsWith("127.") || h == "::1" || h == "0.0.0.0" || h == "::";
        }

        private static bool IsPidAlive(int pid) {
            if (pid <= 4) return false;
            try { using (Process p = Process.GetProcessById(pid)) return !p.HasExited; }
            catch (ArgumentException) { return false; } catch { return true; }
        }

        private static bool IsLocalPortListening(int port, int timeoutMs) {
            if (port <= 0 || port > 65535) return false;
            try {
                using (TcpClient c = new TcpClient()) {
                    IAsyncResult ar = c.BeginConnect("127.0.0.1", port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                    c.EndConnect(ar); return true;
                }
            } catch { return false; }
        }

        private static string QueryProcessImagePathFromHandle(IntPtr hProc) {
            uint cap = 1024; StringBuilder sb = new StringBuilder((int)cap);
            if (QueryFullProcessImageNameW(hProc, 0, sb, ref cap) && cap > 0) return sb.ToString();
            if (Marshal.GetLastWin32Error() == 122) {
                cap = 32768; sb = new StringBuilder((int)cap);
                if (QueryFullProcessImageNameW(hProc, 0, sb, ref cap) && cap > 0) return sb.ToString();
            }
            return "";
        }

        private static string QueryProcessImagePathWin32(int pid) {
            if (pid <= 4) return "";
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return "";
            try { return QueryProcessImagePathFromHandle(hProc); } finally { CloseHandle(hProc); }
        }

        private static bool IsGuardMihomoLeaseValid(RuntimeLeaseStub lease) {
            if (lease == null || lease.Pid <= 4 || String.IsNullOrWhiteSpace(lease.Executable)) return false;
            string expectedPath = ResolveFinalCanonicalPath(lease.Executable);
            if (String.IsNullOrEmpty(expectedPath)) return false;
            try {
                using (Process proc = Process.GetProcessById(lease.Pid)) {
                    if (!String.Equals(proc.ProcessName, "guard-mihomo", StringComparison.OrdinalIgnoreCase)) return false;
                    try { if (proc.HasExited) return false; } catch { }
                    string rawActual = QueryProcessImagePathWin32(lease.Pid);
                    if (String.IsNullOrEmpty(rawActual)) { try { rawActual = proc.MainModule.FileName; } catch { rawActual = ""; } }
                    if (String.IsNullOrEmpty(rawActual)) return false;
                    string actualPath = ResolveFinalCanonicalPath(rawActual);
                    return !String.IsNullOrEmpty(actualPath) && String.Equals(actualPath, expectedPath, StringComparison.OrdinalIgnoreCase);
                }
            } catch { return false; }
        }

        private static string QueryMihomoNamedPipeGetJson(string pipePath, string secret, string route, int timeoutMs) {
            if (String.IsNullOrWhiteSpace(pipePath) || String.IsNullOrWhiteSpace(secret)) return null;
            string shortName = pipePath.Trim();
            if (shortName.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)) shortName = shortName.Substring(9);
            if (String.IsNullOrEmpty(shortName)) return null;
            string body = null;
            ManualResetEventSlim done = new ManualResetEventSlim(false);
            NamedPipeClientStream client = new NamedPipeClientStream(".", shortName, PipeDirection.InOut, PipeOptions.Asynchronous);
            Thread worker = new Thread(delegate() {
                try {
                    client.Connect(timeoutMs);
                    byte[] reqBytes = Encoding.ASCII.GetBytes("GET " + route + " HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer " + secret + "\r\nConnection: close\r\n\r\n");
                    client.Write(reqBytes, 0, reqBytes.Length); client.Flush();
                    using (MemoryStream ms = new MemoryStream()) {
                        byte[] buf = new byte[8192]; int n;
                        while ((n = client.Read(buf, 0, buf.Length)) > 0) { ms.Write(buf, 0, n); if (ms.Length > 2 * 1024 * 1024) return; }
                        string rawHttp = Encoding.UTF8.GetString(ms.ToArray());
                        int hEnd = rawHttp.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        if (hEnd <= 0) return;
                        string status = rawHttp.Substring(0, rawHttp.IndexOf("\r\n", StringComparison.Ordinal));
                        if (status.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase) && status.Contains(" 200 ")) body = rawHttp.Substring(hEnd + 4);
                    }
                } catch { } finally { try { client.Dispose(); } catch { } done.Set(); }
            });
            worker.IsBackground = true; worker.Start();
            if (!done.Wait(timeoutMs + 200)) { try { client.Dispose(); } catch { } return null; }
            return body;
        }

        private static readonly string[] s_requiredRejects = new string[] {
            "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com", "claudemcpcontent.com",
            "160.79.104.0/21", "153.61.208.0/20", "2607:6bc0::/48"
        };

        private static PipeMessage TryFallbackDedicatedOffline(string userDataDir, ShimPolicyFile policy) {
            try {
                string channelDir = Path.Combine(Path.Combine(userDataDir, "private-proxies"), "antigravity");
                string curFile = Path.Combine(channelDir, "current.json"), rtFile = Path.Combine(channelDir, "runtime.json");
                if (!File.Exists(curFile) || !File.Exists(rtFile)) return null;
                SavedChannelStub saved = DeserializeJson<SavedChannelStub>(File.ReadAllText(curFile, Encoding.UTF8));
                RuntimeLeaseStub lease = DeserializeJson<RuntimeLeaseStub>(File.ReadAllText(rtFile, Encoding.UTF8));
                if (saved == null || lease == null || String.IsNullOrWhiteSpace(saved.Revision) || saved.Revision != lease.Revision) return null;
                int port = saved.Port > 0 ? saved.Port : (policy != null ? policy.DedicatedPort : 0);
                if (port <= 0 || port > 65535) return null;
                string revCfg = Path.Combine(Path.Combine(channelDir, saved.Revision), "config.yaml");
                if (!File.Exists(revCfg)) return null;
                string yaml = File.ReadAllText(revCfg, Encoding.UTF8);
                if (!yaml.Contains("mixed-port: " + port) || !yaml.Contains("sniffer:") || !yaml.Contains("enable: true") || !IsGuardMihomoLeaseValid(lease)) return null;
                int[] owners = GetLocalTcpPortOwnerPids(port);
                if (owners.Length != 1 || owners[0] != lease.Pid || lease.Endpoint == null) return null;
                MihomoConfigsResponseStub cfg = DeserializeJson<MihomoConfigsResponseStub>(QueryMihomoNamedPipeGetJson(lease.Endpoint.PipePath, lease.Endpoint.Secret, "/configs", 700));
                if (cfg == null || cfg.MixedPort != port || !String.Equals(cfg.Mode ?? "", "rule", StringComparison.OrdinalIgnoreCase)) return null;
                MihomoRulesResponseStub rulesResp = DeserializeJson<MihomoRulesResponseStub>(QueryMihomoNamedPipeGetJson(lease.Endpoint.PipePath, lease.Endpoint.Secret, "/rules", 700));
                if (rulesResp == null || rulesResp.Rules == null) return null;
                HashSet<string> rejects = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < rulesResp.Rules.Length; i++) {
                    MihomoRuleItemStub r = rulesResp.Rules[i];
                    if (r != null && String.Equals(r.Proxy ?? "", "REJECT", StringComparison.OrdinalIgnoreCase) && !String.IsNullOrWhiteSpace(r.Payload)) rejects.Add(r.Payload.Trim());
                }
                for (int i = 0; i < s_requiredRejects.Length; i++) if (!rejects.Contains(s_requiredRejects[i])) return null;
                if (!IsLocalPortListening(port, 500)) return null;
                string hp = "127.0.0.1:" + port;
                return new PipeMessage { Ok = true, SessionId = "offline-" + Guid.NewGuid().ToString("N"), HttpProxy = "http://" + hp, SocksProxy = "socks5h://" + hp, NoProxy = "localhost,127.0.0.1,::1", Strict = false };
            } catch { return null; }
        }

        private static readonly string[] s_clearEnvKeys = new string[] {
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "WS_PROXY", "WSS_PROXY", "GRPC_PROXY", "NO_PROXY",
            "npm_config_proxy", "npm_config_http_proxy", "npm_config_https_proxy", "npm_config_no_proxy", "npm_config_noproxy",
            "GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_HTTPS_PROXY", "GLOBAL_AGENT_NO_PROXY", "GLOBAL_AGENT_ENVIRONMENT_VARIABLE_NAMESPACE",
            "BUN_CONFIG_PROXY", "REQUEST_METHOD"
        };

        private static IntPtr BuildUnicodeEnvironmentBlock(PipeMessage lease, string channel, int nextDepth) {
            List<KeyValuePair<string, string>> hiddenDriveVars = new List<KeyValuePair<string, string>>();
            SortedDictionary<string, KeyValuePair<string, string>> envMap = new SortedDictionary<string, KeyValuePair<string, string>>(StringComparer.OrdinalIgnoreCase);
            IntPtr block = GetEnvironmentStringsW();
            if (block != IntPtr.Zero) {
                try {
                    long ptr = block.ToInt64();
                    while (true) {
                        string entry = Marshal.PtrToStringUni(new IntPtr(ptr));
                        if (String.IsNullOrEmpty(entry)) break;
                        ptr += ((long)entry.Length + 1L) * 2L;
                        if (entry[0] == '=') { int eq2 = entry.IndexOf('=', 1); if (eq2 > 1) hiddenDriveVars.Add(new KeyValuePair<string, string>(entry.Substring(0, eq2), entry.Substring(eq2 + 1))); }
                        else { int eq = entry.IndexOf('='); if (eq > 0) { string k = entry.Substring(0, eq); envMap[k] = new KeyValuePair<string, string>(k, entry.Substring(eq + 1)); } }
                    }
                } finally { FreeEnvironmentStringsW(block); }
            }
            for (int i = 0; i < s_clearEnvKeys.Length; i++) envMap.Remove(s_clearEnvKeys[i]);
            string hp = lease.HttpProxy ?? "", sp = lease.SocksProxy ?? "", np = String.IsNullOrEmpty(lease.NoProxy) ? "localhost,127.0.0.1,::1" : lease.NoProxy;
            Action<string, string> set = delegate(string k, string v) { envMap[k] = new KeyValuePair<string, string>(k, v); };
            set("HTTP_PROXY", hp); set("HTTPS_PROXY", hp); set("ALL_PROXY", sp);
            set("WS_PROXY", hp); set("WSS_PROXY", hp); set("GRPC_PROXY", hp); set("NO_PROXY", np);
            set("NODE_USE_ENV_PROXY", "1"); set("GUARD_CLI_SESSION_ID", lease.SessionId ?? "");
            set("GUARD_CLI_CHANNEL", channel ?? ""); set("GUARD_CLI_SHIM_DEPTH", nextDepth.ToString());

            List<KeyValuePair<string, string>> finalVars = new List<KeyValuePair<string, string>>(hiddenDriveVars.Count + envMap.Count);
            finalVars.AddRange(hiddenDriveVars);
            foreach (KeyValuePair<string, KeyValuePair<string, string>> kv in envMap) finalVars.Add(kv.Value);
            finalVars.Sort(delegate(KeyValuePair<string, string> a, KeyValuePair<string, string> b) { return String.Compare(a.Key, b.Key, StringComparison.OrdinalIgnoreCase); });

            StringBuilder sb = new StringBuilder(8192);
            for (int i = 0; i < finalVars.Count; i++) sb.Append(finalVars[i].Key).Append('=').Append(finalVars[i].Value ?? "").Append('\0');
            sb.Append('\0');
            byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
            IntPtr outPtr = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, outPtr, bytes.Length);
            return outPtr;
        }

        private static string ReadTextFileAutoEncoding(string filePath) {
            byte[] raw = File.ReadAllBytes(filePath);
            try { string text = new UTF8Encoding(false, true).GetString(raw); return (text.Length > 0 && text[0] == '\uFEFF') ? text.Substring(1) : text; }
            catch { return Encoding.Default.GetString(raw); }
        }

        private static readonly HashSet<string> s_npmExactLines = new HashSet<string>(StringComparer.Ordinal) {
            "@ECHO OFF", "ECHO OFF", "GOTO START", "@GOTO START", ":FIND_DP0", "CALL :FIND_DP0", "@CALL :FIND_DP0",
            "SET DP0=%~DP0", "@SET DP0=%~DP0", "SET \"DP0=%~DP0\"", "@SET \"DP0=%~DP0\"", "EXIT /B", "@EXIT /B",
            ":START", "SETLOCAL", "@SETLOCAL", "REM", ") ELSE (", ")", "@SET \"_PROG=NODE\"", "SET \"_PROG=NODE\""
        };
        private static readonly string[] s_npmPrefixLines = new string[] {
            "REM ", "::", "@IF EXIST \"%DP0%\\NODE.EXE\"", "IF EXIST \"%DP0%\\NODE.EXE\"",
            "@SET \"_PROG=%DP0%\\NODE.EXE\"", "SET \"_PROG=%DP0%\\NODE.EXE\"", "@SET PATHEXT=", "SET PATHEXT=",
            "ENDLOCAL & GOTO #_UNDEFINED_#", "\"%_PROG%\" ", "\"%DP0%\\NODE.EXE\" "
        };

        private static bool IsPureStandardNpmCmdShimContent(string content) {
            string[] lines = content.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length == 0 || lines.Length > 25) return false;
            for (int i = 0; i < lines.Length; i++) {
                string u = lines[i].Trim().ToUpperInvariant();
                if (u.Length == 0 || s_npmExactLines.Contains(u)) continue;
                bool ok = false;
                for (int p = 0; p < s_npmPrefixLines.Length; p++) if (u.StartsWith(s_npmPrefixLines[p], StringComparison.Ordinal)) { ok = true; break; }
                if (!ok) return false;
            }
            return true;
        }

        private static bool TryUnwrapNodeCmdShim(string cmdFilePath, string shimsDir, string selfExePath, string rawTail, out string appName, out string fullCmd) {
            appName = null; fullCmd = null;
            try {
                FileInfo fi = new FileInfo(cmdFilePath);
                if (!fi.Exists || fi.Length > 16384) return false;
                string content = ReadTextFileAutoEncoding(cmdFilePath);
                if (!IsPureStandardNpmCmdShimContent(content)) return false;
                string dp0 = (Path.GetDirectoryName(cmdFilePath) ?? "").TrimEnd('\\', '/');
                int pm = content.LastIndexOf("\"%_prog%\"", StringComparison.OrdinalIgnoreCase);
                if (pm < 0) return false;
                int ts = content.IndexOf("%*", pm, StringComparison.Ordinal);
                if (ts <= pm) return false;
                string between = content.Substring(pm + 9, ts - (pm + 9)).Trim();
                if (!between.StartsWith("\"") || !between.EndsWith("\"") || between.IndexOf('"', 1) != between.Length - 1) return false;
                string rawScript = between.Substring(1, between.Length - 2)
                    .Replace("%dp0%\\", dp0 + "\\").Replace("%dp0%/", dp0 + "\\").Replace("%dp0%", dp0 + "\\").Replace("%~dp0", dp0 + "\\");
                string fullScript = Path.GetFullPath(rawScript);
                if (!File.Exists(fullScript)) return false;
                string bundledNode = Path.Combine(dp0, "node.exe");
                string nodeExe = File.Exists(bundledNode) ? bundledNode : ResolveRealExecutable("node", shimsDir, selfExePath, false, null, new string[] { ".exe" });
                if (String.IsNullOrEmpty(nodeExe) || !File.Exists(nodeExe)) return false;
                appName = nodeExe; fullCmd = "\"" + nodeExe + "\" \"" + fullScript + "\"" + rawTail;
                return true;
            } catch { return false; }
        }

        private static string EscapeArgForCmdExe(string arg) {
            if (String.IsNullOrEmpty(arg)) return "\"\"";
            StringBuilder sb = new StringBuilder(arg.Length + 24).Append('"');
            int bs = 0;
            for (int i = 0; i < arg.Length; i++) {
                char c = arg[i];
                if (c == '\\') bs++;
                else if (c == '"') { sb.Append('\\', bs * 2); bs = 0; sb.Append("\"\""); }
                else if (c == '%') { sb.Append('\\', bs); bs = 0; sb.Append("\"^%\""); }
                else { sb.Append('\\', bs); bs = 0; sb.Append(c); }
            }
            return sb.Append('\\', bs * 2).Append('"').ToString();
        }

        private static bool TryBuildChildLaunchCommand(string targetPath, string shimsDir, string selfExePath, string rawTail, string[] parsedArgv, out string appName, out string fullCmd, out string buildErr) {
            appName = null; fullCmd = null; buildErr = null;
            string ext = (Path.GetExtension(targetPath) ?? "").ToLowerInvariant();
            if (ext == ".cmd" || ext == ".bat") {
                if (TryUnwrapNodeCmdShim(targetPath, shimsDir, selfExePath, rawTail, out appName, out fullCmd)) return true;
                StringBuilder cmdArgs = new StringBuilder();
                if (parsedArgv != null) {
                    for (int i = 1; i < parsedArgv.Length; i++) {
                        string a = parsedArgv[i] ?? "";
                        if (a.IndexOf('\r') >= 0 || a.IndexOf('\n') >= 0) {
                            buildErr = "目标批处理脚本 (.cmd/.bat) 不支持包含换行符的参数，请改用原生可执行文件或标准 Node CLI。";
                            return false;
                        }
                        cmdArgs.Append(' ').Append(EscapeArgForCmdExe(a));
                    }
                }
                string comspec = Environment.GetEnvironmentVariable("ComSpec");
                if (String.IsNullOrEmpty(comspec) || !File.Exists(comspec)) comspec = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                appName = comspec; fullCmd = "\"" + comspec + "\" /d /s /c \"\"" + targetPath + "\"" + cmdArgs + "\"";
                return true;
            }
            if (ext == ".ps1") {
                string psExe = ResolveRealExecutable("pwsh", shimsDir, selfExePath, false, null, new string[] { ".exe" });
                if (String.IsNullOrEmpty(psExe) || !File.Exists(psExe)) psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
                appName = psExe; fullCmd = "\"" + psExe + "\" -NoProfile -ExecutionPolicy Bypass -File \"" + targetPath + "\"" + rawTail;
                return true;
            }
            appName = targetPath; fullCmd = "\"" + targetPath + "\"" + rawTail;
            return true;
        }

        private static int Main(string[] args) {
            if (args != null && args.Length > 0 && args[0] == "--guard-win32-helper-daemon" && Environment.GetEnvironmentVariable("GUARD_WIN32_HELPER_MODE") == "1")
                return RunWin32HelperLoop();

            try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }
            int shimDepth = 0;
            int.TryParse(Environment.GetEnvironmentVariable("GUARD_CLI_SHIM_DEPTH") ?? "0", out shimDepth);
            if (shimDepth >= 3) { WriteGuardError("检测到 CLI 垫片递归自调用，已中止执行以防进程风暴。"); return 126; }

            string selfExePath;
            try { selfExePath = Process.GetCurrentProcess().MainModule.FileName; } catch { selfExePath = typeof(Program).Assembly.Location; }

            string shimsDir = Path.GetDirectoryName(selfExePath) ?? "", userDataDir = Path.GetDirectoryName(shimsDir) ?? "";
            string cmdName = (Path.GetFileNameWithoutExtension(selfExePath) ?? "").Trim().ToLowerInvariant();
            if (String.IsNullOrEmpty(cmdName)) { WriteGuardError("无法识别 CLI 命令垫片名称"); return 126; }

            bool forceClaudeStrict = cmdName == "claude" || cmdName.StartsWith("claude-");
            ShimPolicyFile policy = null;
            string policyPath = Path.Combine(shimsDir, cmdName + ".policy.json");
            if (File.Exists(policyPath)) { try { policy = DeserializeJson<ShimPolicyFile>(File.ReadAllText(policyPath, Encoding.UTF8)); } catch { } }
            if (!forceClaudeStrict && (policy == null || policy.Schema != 1)) {
                WriteGuardError("命令 \"" + cmdName + "\" 的代理策略元数据缺失或已损坏，请打开代理地区卫士重新同步 CLI 接管配置。");
                return 126;
            }

            bool isStrict = forceClaudeStrict || (policy != null && (policy.Strict || policy.Channel == "claude"));
            string channel = isStrict ? "claude" : "antigravity", customDesktopExe = policy != null ? policy.CustomDesktopExePath : null;
            string rawCmdLine = Marshal.PtrToStringUni(GetCommandLineW()) ?? "";
            string[] parsedArgv = ParseCommandLineArgs(rawCmdLine), allSettingsArgs = ExtractAllSettingsArgs(parsedArgv);
            string rawTail = ExtractRawArgumentsTail(rawCmdLine);
            string envClaudeConfigDir = Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR") ?? "";
            string envAnthropicBaseUrl = Environment.GetEnvironmentVariable("ANTHROPIC_BASE_URL") ?? "";
            string envNodeOptions = Environment.GetEnvironmentVariable("NODE_OPTIONS") ?? "";

            if (isStrict) {
                if (envNodeOptions.IndexOf("--no-use-env-proxy", StringComparison.OrdinalIgnoreCase) >= 0) {
                    WriteGuardError("检测到 NODE_OPTIONS 包含 --no-use-env-proxy，会导致代理失效泄露流量，已阻断启动。"); return 126;
                }
                if (IsLoopbackEndpointUrl(envAnthropicBaseUrl)) {
                    WriteGuardError("检测到 ANTHROPIC_BASE_URL 指向本地回环地址 (" + envAnthropicBaseUrl + ")，可能绕过专属锁区通道，已阻断启动。"); return 126;
                }
            }

            string targetPath = ResolveRealExecutable(cmdName, shimsDir, selfExePath, isStrict, customDesktopExe, null);
            if (String.IsNullOrEmpty(targetPath)) { WriteGuardError("未在本机 PATH 中找到真实的 \"" + cmdName + "\" 可执行文件，请先确认该 CLI 已正确安装。"); return 127; }

            string appName, childCmdLineStr, buildErr;
            if (!TryBuildChildLaunchCommand(targetPath, shimsDir, selfExePath, rawTail, parsedArgv, out appName, out childCmdLineStr, out buildErr)) {
                WriteGuardError(buildErr ?? "构造子进程启动命令失败"); return 126;
            }

            NamedPipeClientStream pipe = null; StreamReader pipeReader = null; StreamWriter pipeWriter = null;
            object writeLock = new object(); PipeMessage lease = null;

            try {
                string endpointFile = Path.Combine(userDataDir, "cli-session-endpoint.json");
                SessionEndpointFile endpoint = File.Exists(endpointFile) ? DeserializeJson<SessionEndpointFile>(File.ReadAllText(endpointFile, Encoding.UTF8)) : null;

                if (endpoint != null && !String.IsNullOrEmpty(endpoint.PipeName) && !String.IsNullOrEmpty(endpoint.Token) && IsPidAlive(endpoint.Pid)) {
                    int currentPid = Process.GetCurrentProcess().Id;
                    string proofNonce = Guid.NewGuid().ToString("N"), proofPipeShortName = "guard-cli-proof-" + currentPid + "-" + proofNonce;
                    PipeSecurity pipeSec = null;
                    try {
                        WindowsIdentity winId = WindowsIdentity.GetCurrent();
                        if (winId != null && winId.User != null) { pipeSec = new PipeSecurity(); pipeSec.AddAccessRule(new PipeAccessRule(winId.User, PipeAccessRights.FullControl, AccessControlType.Allow)); }
                    } catch { pipeSec = null; }

                    using (NamedPipeServerStream proofServer = pipeSec != null
                        ? new NamedPipeServerStream(proofPipeShortName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 256, 256, pipeSec)
                        : new NamedPipeServerStream(proofPipeShortName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous)) {
                        NamedPipeServerStream capturedProof = proofServer;
                        byte[] proofPayload = Encoding.ASCII.GetBytes(proofNonce + "\n");
                        Thread proofThread = new Thread(delegate() {
                            try { capturedProof.WaitForConnection(); capturedProof.Write(proofPayload, 0, proofPayload.Length); capturedProof.Flush(); capturedProof.ReadByte(); } catch { }
                        }) { IsBackground = true };
                        proofThread.Start();

                        try {
                            pipe = new NamedPipeClientStream(".", endpoint.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                            pipe.Connect(1500);
                            UTF8Encoding utf8 = new UTF8Encoding(false);
                            pipeReader = new StreamReader(pipe, utf8, false, 4096, true);
                            pipeWriter = new StreamWriter(pipe, utf8, 4096, true) { AutoFlush = true };
                            pipeWriter.WriteLine(SerializeJson(new PipeMessage {
                                Type = "acquire", Token = endpoint.Token, Command = cmdName, Channel = channel,
                                ShimPid = currentPid, TargetPath = targetPath, Cwd = Environment.CurrentDirectory,
                                SettingsPath = allSettingsArgs.Length > 0 ? allSettingsArgs[allSettingsArgs.Length - 1] : "",
                                SettingsPaths = allSettingsArgs.Length > 0 ? allSettingsArgs : null,
                                ClaudeConfigDir = envClaudeConfigDir, AnthropicBaseUrl = envAnthropicBaseUrl, NodeOptions = envNodeOptions,
                                ProofPipeName = proofPipeShortName, ProofNonce = proofNonce
                            }));

                            string respLine = null; Exception readErr = null;
                            ManualResetEventSlim readDone = new ManualResetEventSlim(false);
                            Thread readThread = new Thread(delegate() {
                                try { respLine = pipeReader.ReadLine(); } catch (Exception ex) { readErr = ex; } finally { readDone.Set(); }
                            }) { IsBackground = true };
                            readThread.Start();

                            if (!readDone.Wait(22000)) { WriteGuardError("等待代理地区卫士完成启动前安全校验超时，已阻断启动。"); return 126; }
                            if (readErr != null || String.IsNullOrEmpty(respLine)) { pipe.Dispose(); pipe = null; }
                            else lease = DeserializeJson<PipeMessage>(respLine);
                        } catch { if (pipe != null) { try { pipe.Dispose(); } catch { } pipe = null; } }
                    }
                }

                if (lease == null) {
                    if (isStrict) { WriteGuardError("代理地区卫士未运行，已阻断 " + cmdName + " 启动以防流量泄露。请先启动代理地区卫士并完成节点三重校验。"); return 126; }
                    lease = TryFallbackDedicatedOffline(userDataDir, policy);
                    if (lease == null) { WriteGuardError("专属代理通道尚未就绪，请先打开代理地区卫士并为专属代理选择节点。"); return 126; }
                }
                if (!lease.Ok) { WriteGuardError(String.IsNullOrEmpty(lease.Error) ? ("启动 " + cmdName + " 被安全策略拦截") : lease.Error); return 126; }

                isStrict = isStrict || lease.Strict;
                if (isStrict && pipe == null) { WriteGuardError("严格守护会话未能建立实时熔断通道，已阻断启动。"); return 126; }
                if (String.IsNullOrEmpty(lease.HttpProxy) || String.IsNullOrEmpty(lease.SocksProxy)) { WriteGuardError("未分配有效的本地专属代理端口，已阻断启动。"); return 126; }

                IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null);
                if (hJob == IntPtr.Zero) { WriteGuardError("无法创建进程保护作业对象 (Win32 Error " + Marshal.GetLastWin32Error() + ")"); return 126; }

                try {
                    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jobInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                    jobInfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, ref jobInfo, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))) {
                        WriteGuardError("无法配置进程保护作业对象 (Win32 Error " + Marshal.GetLastWin32Error() + ")"); return 126;
                    }
                    s_ctrlHandler = delegate(int ctrlType) { return ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT; };
                    SetConsoleCtrlHandler(s_ctrlHandler, true);

                    IntPtr envBlock = BuildUnicodeEnvironmentBlock(lease, channel, shimDepth + 1);
                    STARTUPINFO si = new STARTUPINFO { cb = Marshal.SizeOf(typeof(STARTUPINFO)) };
                    IntPtr stdIn = GetStdHandle(STD_INPUT_HANDLE), stdOut = GetStdHandle(STD_OUTPUT_HANDLE), stdErr = GetStdHandle(STD_ERROR_HANDLE);
                    if (stdIn != INVALID_HANDLE_VALUE || stdOut != INVALID_HANDLE_VALUE || stdErr != INVALID_HANDLE_VALUE) {
                        si.dwFlags = STARTF_USESTDHANDLES;
                        si.hStdInput = stdIn != INVALID_HANDLE_VALUE ? stdIn : IntPtr.Zero;
                        si.hStdOutput = stdOut != INVALID_HANDLE_VALUE ? stdOut : IntPtr.Zero;
                        si.hStdError = stdErr != INVALID_HANDLE_VALUE ? stdErr : IntPtr.Zero;
                    }

                    PROCESS_INFORMATION pi; bool created;
                    try { created = CreateProcessW(appName, new StringBuilder(childCmdLineStr), IntPtr.Zero, IntPtr.Zero, true, CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, envBlock, null, ref si, out pi); }
                    finally { Marshal.FreeHGlobal(envBlock); }
                    if (!created) { WriteGuardError("启动 \"" + targetPath + "\" 失败 (Win32 Error " + Marshal.GetLastWin32Error() + ")"); return 126; }

                    if (!AssignProcessToJobObject(hJob, pi.hProcess)) {
                        int err = Marshal.GetLastWin32Error();
                        TerminateProcess(pi.hProcess, 126); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                        WriteGuardError("绑定进程保护作业对象失败，已安全中止启动 (Win32 Error " + err + ")");
                        return 126;
                    }

                    if (pipe != null && pipeWriter != null) {
                        try {
                            lock (writeLock) pipeWriter.WriteLine(SerializeJson(new PipeMessage { Type = "started", SessionId = lease.SessionId, ChildPid = pi.dwProcessId }));
                        } catch {
                            if (isStrict) {
                                TerminateJobObject(hJob, 126); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                                WriteGuardError("守护会话连接中断，已中止启动以防流量泄露。"); return 126;
                            }
                        }

                        StreamReader watchReader = pipeReader; IntPtr watchJob = hJob; bool watchStrict = isStrict;
                        ManualResetEventSlim watcherArmed = new ManualResetEventSlim(false);
                        Thread watchThread = new Thread(delegate() {
                            watcherArmed.Set();
                            try {
                                while (!s_childExited) {
                                    string line = watchReader.ReadLine();
                                    if (line == null) break;
                                    PipeMessage incoming = null;
                                    try { incoming = DeserializeJson<PipeMessage>(line); } catch { }
                                    if (incoming != null && incoming.Type == "kill") {
                                        s_terminatedByGuard = true;
                                        TerminateJobObject(watchJob, 137);
                                        WriteGuardErrorBounded("已终止 " + cmdName + " 会话：" + (String.IsNullOrEmpty(incoming.Reason) ? "触发安全保护熔断" : incoming.Reason), 150);
                                        return;
                                    }
                                }
                            } catch { }
                            if (!s_childExited && watchStrict && !s_terminatedByGuard) {
                                s_terminatedByGuard = true;
                                TerminateJobObject(watchJob, 137);
                                WriteGuardErrorBounded("守护服务连接已断开，已同步终止 Claude CLI 会话以防裸奔。", 150);
                            }
                        }) { IsBackground = true };
                        watchThread.Start();
                        watcherArmed.Wait(500);
                    }

                    if (s_terminatedByGuard) { TerminateJobObject(hJob, 137); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return 137; }
                    ResumeThread(pi.hThread); CloseHandle(pi.hThread);
                    WaitForSingleObject(pi.hProcess, INFINITE);
                    s_childExited = true;

                    uint rawExitCode = 0;
                    if (!GetExitCodeProcess(pi.hProcess, out rawExitCode)) rawExitCode = 1;
                    if (s_terminatedByGuard && rawExitCode == 0) rawExitCode = 137;
                    if (pipe != null && pipeWriter != null && !s_terminatedByGuard) {
                        try { lock (writeLock) pipeWriter.WriteLine(SerializeJson(new PipeMessage { Type = "exited", SessionId = lease.SessionId, ExitCode = unchecked((int)rawExitCode) })); } catch { }
                    }
                    CloseHandle(pi.hProcess);
                    return unchecked((int)rawExitCode);
                } finally { CloseHandle(hJob); }
            } finally { if (pipe != null) { try { pipe.Dispose(); } catch { } } }
        }
    }
}
