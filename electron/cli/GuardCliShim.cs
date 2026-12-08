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

namespace ProxyRegionGuard.CliShim
{
    [DataContract]
    internal sealed class ShimPolicyFile
    {
        [DataMember(Name = "schema")]
        public int Schema { get; set; }

        [DataMember(Name = "command")]
        public string Command { get; set; }

        [DataMember(Name = "channel")]
        public string Channel { get; set; }

        [DataMember(Name = "strict")]
        public bool Strict { get; set; }

        [DataMember(Name = "dedicatedPort")]
        public int DedicatedPort { get; set; }

        [DataMember(Name = "customDesktopExePath", EmitDefaultValue = false)]
        public string CustomDesktopExePath { get; set; }
    }

    [DataContract]
    internal sealed class SessionEndpointFile
    {
        [DataMember(Name = "pipeName")]
        public string PipeName { get; set; }

        [DataMember(Name = "token")]
        public string Token { get; set; }

        [DataMember(Name = "pid")]
        public int Pid { get; set; }
    }

    [DataContract]
    internal sealed class SavedChannelStub
    {
        [DataMember(Name = "port")]
        public int Port { get; set; }

        [DataMember(Name = "revision")]
        public string Revision { get; set; }
    }

    [DataContract]
    internal sealed class RuntimeEndpointStub
    {
        [DataMember(Name = "pipePath")]
        public string PipePath { get; set; }

        [DataMember(Name = "secret")]
        public string Secret { get; set; }
    }

    [DataContract]
    internal sealed class RuntimeLeaseStub
    {
        [DataMember(Name = "pid")]
        public int Pid { get; set; }

        [DataMember(Name = "revision")]
        public string Revision { get; set; }

        [DataMember(Name = "executable")]
        public string Executable { get; set; }

        [DataMember(Name = "endpoint")]
        public RuntimeEndpointStub Endpoint { get; set; }
    }

    [DataContract]
    internal sealed class MihomoConfigsResponseStub
    {
        [DataMember(Name = "mixed-port")]
        public int MixedPort { get; set; }

        [DataMember(Name = "mode")]
        public string Mode { get; set; }
    }

    [DataContract]
    internal sealed class MihomoRuleItemStub
    {
        [DataMember(Name = "payload")]
        public string Payload { get; set; }

        [DataMember(Name = "proxy")]
        public string Proxy { get; set; }
    }

    [DataContract]
    internal sealed class MihomoRulesResponseStub
    {
        [DataMember(Name = "rules")]
        public MihomoRuleItemStub[] Rules { get; set; }
    }

    [DataContract]
    internal sealed class PipeMessage
    {
        [DataMember(Name = "type", EmitDefaultValue = false)]
        public string Type { get; set; }

        [DataMember(Name = "token", EmitDefaultValue = false)]
        public string Token { get; set; }

        [DataMember(Name = "command", EmitDefaultValue = false)]
        public string Command { get; set; }

        [DataMember(Name = "channel", EmitDefaultValue = false)]
        public string Channel { get; set; }

        [DataMember(Name = "shimPid", EmitDefaultValue = false)]
        public int ShimPid { get; set; }

        [DataMember(Name = "childPid", EmitDefaultValue = false)]
        public int ChildPid { get; set; }

        [DataMember(Name = "exitCode", EmitDefaultValue = false)]
        public int ExitCode { get; set; }

        [DataMember(Name = "targetPath", EmitDefaultValue = false)]
        public string TargetPath { get; set; }

        [DataMember(Name = "cwd", EmitDefaultValue = false)]
        public string Cwd { get; set; }

        [DataMember(Name = "settingsPath", EmitDefaultValue = false)]
        public string SettingsPath { get; set; }

        [DataMember(Name = "settingsPaths", EmitDefaultValue = false)]
        public string[] SettingsPaths { get; set; }

        [DataMember(Name = "claudeConfigDir", EmitDefaultValue = false)]
        public string ClaudeConfigDir { get; set; }

        [DataMember(Name = "anthropicBaseUrl", EmitDefaultValue = false)]
        public string AnthropicBaseUrl { get; set; }

        [DataMember(Name = "nodeOptions", EmitDefaultValue = false)]
        public string NodeOptions { get; set; }

        [DataMember(Name = "proofPipeName", EmitDefaultValue = false)]
        public string ProofPipeName { get; set; }

        [DataMember(Name = "proofNonce", EmitDefaultValue = false)]
        public string ProofNonce { get; set; }

        [DataMember(Name = "sessionId", EmitDefaultValue = false)]
        public string SessionId { get; set; }

        [DataMember(Name = "ok")]
        public bool Ok { get; set; }

        [DataMember(Name = "error", EmitDefaultValue = false)]
        public string Error { get; set; }

        [DataMember(Name = "reason", EmitDefaultValue = false)]
        public string Reason { get; set; }

        [DataMember(Name = "httpProxy", EmitDefaultValue = false)]
        public string HttpProxy { get; set; }

        [DataMember(Name = "socksProxy", EmitDefaultValue = false)]
        public string SocksProxy { get; set; }

        [DataMember(Name = "noProxy", EmitDefaultValue = false)]
        public string NoProxy { get; set; }

        [DataMember(Name = "strict")]
        public bool Strict { get; set; }
    }

    internal static class Program
    {
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const int STARTF_USESTDHANDLES = 0x00000100;
        private const int STD_INPUT_HANDLE = -10;
        private const int STD_OUTPUT_HANDLE = -11;
        private const int STD_ERROR_HANDLE = -12;
        private const uint INFINITE = 0xFFFFFFFF;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const int JobObjectExtendedLimitInformation = 9;
        private const int CTRL_C_EVENT = 0;
        private const int CTRL_BREAK_EVENT = 1;

        private const uint FILE_SHARE_READ_WRITE_DELETE = 0x00000001 | 0x00000002 | 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_LISTENER = 3;

        private delegate bool ConsoleCtrlDelegate(int ctrlType);
        private static ConsoleCtrlDelegate s_ctrlHandler;
        private static volatile bool s_childExited;
        private static volatile bool s_terminatedByGuard;

        [StructLayout(LayoutKind.Sequential)]
        private struct STARTUPINFO
        {
            public int cb;
            public IntPtr lpReserved;
            public IntPtr lpDesktop;
            public IntPtr lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;
            public uint remoteAddr;
            public uint remotePort;
            public uint owningPid;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetCommandLineW();

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CommandLineToArgvW(string lpCmdLine, out int pNumArgs);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetEnvironmentStringsW();

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool FreeEnvironmentStringsW(IntPtr lpszEnvironmentBlock);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(
            IntPtr hFile,
            StringBuilder lpszFilePath,
            uint cchFilePath,
            uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(
            uint dwDesiredAccess,
            bool bInheritHandle,
            int dwProcessId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageNameW(
            IntPtr hProcess,
            uint dwFlags,
            StringBuilder lpExeName,
            ref uint lpdwSize);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int pdwSize,
            bool bOrder,
            int ulAf,
            int TableClass,
            uint Reserved);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(
            IntPtr hJob,
            int jobObjectInfoClass,
            ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
            int cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handlerRoutine, bool add);

        private static T DeserializeJson<T>(string json) where T : class
        {
            if (String.IsNullOrWhiteSpace(json)) return null;
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            using (MemoryStream ms = new MemoryStream(bytes))
            {
                DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(T));
                return ser.ReadObject(ms) as T;
            }
        }

        private static string SerializeJson<T>(T value)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(T));
                ser.WriteObject(ms, value);
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        private static void WriteGuardError(string message)
        {
            try
            {
                Console.Error.WriteLine("[代理地区卫士] " + message);
                Console.Error.Flush();
            }
            catch
            {
            }
        }

        private static void WriteGuardErrorBounded(string message, int timeoutMs)
        {
            try
            {
                ManualResetEventSlim done = new ManualResetEventSlim(false);
                Thread writer = new Thread(delegate()
                {
                    try
                    {
                        Console.Error.WriteLine();
                        Console.Error.WriteLine("[代理地区卫士] " + message);
                        Console.Error.Flush();
                    }
                    catch
                    {
                    }
                    finally
                    {
                        done.Set();
                    }
                });
                writer.IsBackground = true;
                writer.Start();
                done.Wait(timeoutMs);
            }
            catch
            {
            }
        }

        private static string ResolveFinalCanonicalPath(string rawPath)
        {
            if (String.IsNullOrWhiteSpace(rawPath)) return "";
            string trimmed = rawPath.Trim().Trim('"');
            if (trimmed.Length == 0) return "";
            if (trimmed.IndexOf('%') >= 0)
            {
                trimmed = Environment.ExpandEnvironmentVariables(trimmed);
                if (trimmed.IndexOf('%') >= 0) return "";
            }
            try
            {
                if (!Path.IsPathRooted(trimmed)) return "";
                // Reject drive-relative paths like "C:foo"
                if (trimmed.Length >= 2 && trimmed[1] == ':' && (trimmed.Length == 2 || (trimmed[2] != '\\' && trimmed[2] != '/')))
                {
                    return "";
                }
                string full = Path.GetFullPath(trimmed);
                IntPtr handle = CreateFileW(
                    full,
                    0,
                    FILE_SHARE_READ_WRITE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    IntPtr.Zero);
                if (handle != IntPtr.Zero && handle != INVALID_HANDLE_VALUE)
                {
                    try
                    {
                        StringBuilder sb = new StringBuilder(1024);
                        uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
                        if (len > sb.Capacity)
                        {
                            sb = new StringBuilder((int)len + 4);
                            len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
                        }
                        if (len > 0 && len < sb.Capacity)
                        {
                            string resolved = sb.ToString();
                            if (resolved.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                            {
                                resolved = @"\\" + resolved.Substring(8);
                            }
                            else if (resolved.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
                            {
                                resolved = resolved.Substring(4);
                            }
                            return resolved.TrimEnd('\\', '/');
                        }
                    }
                    finally
                    {
                        CloseHandle(handle);
                    }
                }
                return full.TrimEnd('\\', '/');
            }
            catch
            {
                return "";
            }
        }

        private static bool IsClaudeDesktopGuiPath(string candidatePath, string customDesktopExePath)
        {
            if (!String.IsNullOrWhiteSpace(customDesktopExePath))
            {
                string normCustom = ResolveFinalCanonicalPath(customDesktopExePath);
                string normCand = ResolveFinalCanonicalPath(candidatePath);
                if (normCustom.Length > 0 && String.Equals(normCustom, normCand, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            string lower = candidatePath.Replace('/', '\\').ToLowerInvariant();
            string fileName = Path.GetFileName(lower);
            if (fileName == "claude-desktop.exe") return true;
            if (lower.Contains("\\anthropicclaude\\")) return true;
            if (lower.Contains("\\windowsapps\\claude_")) return true;
            if (lower.Contains("\\programs\\claude\\") && !lower.Contains("claude-code")) return true;
            return false;
        }

        private static string ResolveRealExecutable(
            string cmdName,
            string shimsDir,
            string selfExePath,
            bool isClaudeStrict,
            string customDesktopExePath,
            string[] allowedExts)
        {
            string normShims = ResolveFinalCanonicalPath(shimsDir);
            string normSelf = ResolveFinalCanonicalPath(selfExePath);

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            string[] dirs = pathEnv.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            string[] exts = allowedExts ?? new string[] { ".exe", ".com", ".cmd", ".bat", ".ps1" };

            for (int i = 0; i < dirs.Length; i++)
            {
                string normDir = ResolveFinalCanonicalPath(dirs[i]);
                if (normDir.Length == 0) continue;
                if (normShims.Length > 0 && String.Equals(normDir, normShims, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                for (int e = 0; e < exts.Length; e++)
                {
                    string candidate;
                    try
                    {
                        candidate = Path.Combine(normDir, cmdName + exts[e]);
                    }
                    catch
                    {
                        continue;
                    }

                    if (!File.Exists(candidate)) continue;
                    string canonicalCandidate = ResolveFinalCanonicalPath(candidate);
                    if (canonicalCandidate.Length == 0) continue;
                    if (normSelf.Length > 0 && String.Equals(canonicalCandidate, normSelf, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    if (normShims.Length > 0 &&
                        canonicalCandidate.StartsWith(normShims + "\\", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    if (isClaudeStrict && IsClaudeDesktopGuiPath(canonicalCandidate, customDesktopExePath))
                    {
                        continue;
                    }
                    return canonicalCandidate;
                }
            }
            return null;
        }

        private static string[] ParseCommandLineArgs(string rawCmdLine)
        {
            if (String.IsNullOrEmpty(rawCmdLine)) return new string[0];
            int argc;
            IntPtr argvPtr = CommandLineToArgvW(rawCmdLine, out argc);
            if (argvPtr == IntPtr.Zero) return new string[0];
            try
            {
                string[] result = new string[argc];
                for (int i = 0; i < argc; i++)
                {
                    IntPtr itemPtr = Marshal.ReadIntPtr(argvPtr, i * IntPtr.Size);
                    result[i] = Marshal.PtrToStringUni(itemPtr) ?? "";
                }
                return result;
            }
            finally
            {
                LocalFree(argvPtr);
            }
        }

        private static string ExtractRawArgumentsTail(string rawCmdLine)
        {
            if (String.IsNullOrEmpty(rawCmdLine)) return "";
            int idx = 0;
            int len = rawCmdLine.Length;
            while (idx < len && Char.IsWhiteSpace(rawCmdLine[idx])) idx++;
            if (idx >= len) return "";

            bool inQuotes = false;
            while (idx < len)
            {
                char c = rawCmdLine[idx];
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                    idx++;
                    continue;
                }
                if (!inQuotes && Char.IsWhiteSpace(c))
                {
                    break;
                }
                idx++;
            }

            if (idx >= len) return "";
            string tail = rawCmdLine.Substring(idx);
            if (tail.Length > 0 && !Char.IsWhiteSpace(tail[0]))
            {
                return " " + tail;
            }
            return tail;
        }

        private static string[] ExtractAllSettingsArgs(string[] argv)
        {
            if (argv == null || argv.Length <= 1) return new string[0];
            List<string> results = new List<string>();
            for (int i = 1; i < argv.Length; i++)
            {
                string a = argv[i] ?? "";
                if (String.Equals(a, "--settings", StringComparison.Ordinal) && i + 1 < argv.Length)
                {
                    results.Add(argv[i + 1] ?? "");
                    i++;
                }
                else if (a.StartsWith("--settings=", StringComparison.Ordinal))
                {
                    results.Add(a.Substring("--settings=".Length));
                }
            }
            return results.ToArray();
        }

        private static bool IsLoopbackEndpointUrl(string rawUrl)
        {
            if (String.IsNullOrWhiteSpace(rawUrl)) return false;
            string candidate = rawUrl.Trim();
            if (!candidate.Contains("://"))
            {
                candidate = "http://" + candidate;
            }
            Uri parsed;
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out parsed))
            {
                return false;
            }
            string host = (parsed.Host ?? "").Trim('[', ']').ToLowerInvariant();
            return host == "localhost" ||
                   host == "localhost." ||
                   host.EndsWith(".localhost") ||
                   host.EndsWith(".localhost.") ||
                   host == "127.0.0.1" ||
                   host.StartsWith("127.") ||
                   host == "::1" ||
                   host == "0.0.0.0" ||
                   host == "::";
        }

        private static bool IsPidAlive(int pid)
        {
            if (pid <= 4) return false;
            try
            {
                using (Process proc = Process.GetProcessById(pid))
                {
                    return !proc.HasExited;
                }
            }
            catch (ArgumentException)
            {
                return false;
            }
            catch
            {
                return true;
            }
        }

        private static bool IsLocalPortListening(int port, int timeoutMs)
        {
            if (port <= 0 || port > 65535) return false;
            try
            {
                using (TcpClient client = new TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect("127.0.0.1", port, null, null);
                    bool signaled = ar.AsyncWaitHandle.WaitOne(timeoutMs);
                    if (!signaled) return false;
                    client.EndConnect(ar);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool VerifyLocalTcpPortOwnedByPid(int port, int expectedPid)
        {
            if (port <= 0 || port > 65535 || expectedPid <= 4) return false;
            try
            {
                List<int> exactLoopbackOwners = new List<int>();
                List<int> wildcardOwners = new List<int>();

                // 1. Query IPv4 listening table
                int sizeV4 = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref sizeV4, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
                if (sizeV4 > 0)
                {
                    IntPtr bufV4 = Marshal.AllocHGlobal(sizeV4);
                    try
                    {
                        if (GetExtendedTcpTable(bufV4, ref sizeV4, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0)
                        {
                            int numEntries = Marshal.ReadInt32(bufV4);
                            IntPtr rowPtr = new IntPtr(bufV4.ToInt64() + 4);
                            int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                            for (int i = 0; i < numEntries; i++)
                            {
                                MIB_TCPROW_OWNER_PID row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                                rowPtr = new IntPtr(rowPtr.ToInt64() + rowSize);
                                int localPort = (int)(((row.localPort & 0xFF) << 8) | ((row.localPort >> 8) & 0xFF));
                                if (localPort != port) continue;
                                int owner = unchecked((int)row.owningPid);
                                if (row.localAddr == 0x0100007FU) // 127.0.0.1
                                {
                                    if (!exactLoopbackOwners.Contains(owner)) exactLoopbackOwners.Add(owner);
                                }
                                else if (row.localAddr == 0U) // 0.0.0.0
                                {
                                    if (!wildcardOwners.Contains(owner)) wildcardOwners.Add(owner);
                                }
                            }
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(bufV4);
                    }
                }

                // 2. Query IPv6 listening table for :: dual-stack wildcard
                int sizeV6 = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref sizeV6, false, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0);
                if (sizeV6 > 0)
                {
                    IntPtr bufV6 = Marshal.AllocHGlobal(sizeV6);
                    try
                    {
                        if (GetExtendedTcpTable(bufV6, ref sizeV6, false, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0)
                        {
                            int numEntries = Marshal.ReadInt32(bufV6);
                            long offset = bufV6.ToInt64() + 4;
                            // MIB_TCP6ROW_OWNER_PID is 56 bytes: 16 (localAddr) + 4 (localScope) + 4 (localPort) + 16 (remoteAddr) + 4 (remoteScope) + 4 (remotePort) + 4 (state) + 4 (owningPid)
                            for (int i = 0; i < numEntries; i++)
                            {
                                IntPtr rowPtr = new IntPtr(offset + (long)i * 56L);
                                bool allZero = true;
                                for (int b = 0; b < 16; b++)
                                {
                                    if (Marshal.ReadByte(rowPtr, b) != 0)
                                    {
                                        allZero = false;
                                        break;
                                    }
                                }
                                uint rawPort = unchecked((uint)Marshal.ReadInt32(rowPtr, 20));
                                int localPort = (int)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));
                                if (allZero && localPort == port)
                                {
                                    int owner = Marshal.ReadInt32(rowPtr, 52);
                                    if (!wildcardOwners.Contains(owner)) wildcardOwners.Add(owner);
                                }
                            }
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(bufV6);
                    }
                }

                List<int> effectiveOwners = exactLoopbackOwners.Count > 0 ? exactLoopbackOwners : wildcardOwners;
                return effectiveOwners.Count == 1 && effectiveOwners[0] == expectedPid;
            }
            catch
            {
                return false;
            }
        }

        private static string QueryProcessImagePathWin32(int pid)
        {
            if (pid <= 4) return "";
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return "";
            try
            {
                uint cap = 1024;
                StringBuilder sb = new StringBuilder((int)cap);
                if (QueryFullProcessImageNameW(hProc, 0, sb, ref cap) && cap > 0)
                {
                    return sb.ToString();
                }
                if (Marshal.GetLastWin32Error() == 122)
                {
                    cap = 32768;
                    StringBuilder large = new StringBuilder((int)cap);
                    if (QueryFullProcessImageNameW(hProc, 0, large, ref cap) && cap > 0)
                    {
                        return large.ToString();
                    }
                }
                return "";
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private static bool IsGuardMihomoLeaseValid(RuntimeLeaseStub lease)
        {
            if (lease == null || lease.Pid <= 4 || String.IsNullOrWhiteSpace(lease.Executable))
            {
                return false;
            }
            string expectedPath = ResolveFinalCanonicalPath(lease.Executable);
            if (String.IsNullOrEmpty(expectedPath))
            {
                return false;
            }
            try
            {
                using (Process proc = Process.GetProcessById(lease.Pid))
                {
                    if (!String.Equals(proc.ProcessName, "guard-mihomo", StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                    try
                    {
                        if (proc.HasExited) return false;
                    }
                    catch
                    {
                    }
                    string rawActualPath = QueryProcessImagePathWin32(lease.Pid);
                    if (String.IsNullOrEmpty(rawActualPath))
                    {
                        try
                        {
                            rawActualPath = proc.MainModule.FileName;
                        }
                        catch
                        {
                            rawActualPath = "";
                        }
                    }
                    if (String.IsNullOrEmpty(rawActualPath))
                    {
                        // Fail-Closed: 无法读取进程真实可执行路径时拒绝签发离线租约
                        return false;
                    }
                    string actualPath = ResolveFinalCanonicalPath(rawActualPath);
                    if (String.IsNullOrEmpty(actualPath) ||
                        !String.Equals(actualPath, expectedPath, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static string QueryMihomoNamedPipeGetJson(string pipePath, string secret, string route, int timeoutMs)
        {
            if (String.IsNullOrWhiteSpace(pipePath) || String.IsNullOrWhiteSpace(secret))
            {
                return null;
            }
            string shortPipeName = pipePath.Trim();
            const string pipePrefix = @"\\.\pipe\";
            if (shortPipeName.StartsWith(pipePrefix, StringComparison.OrdinalIgnoreCase))
            {
                shortPipeName = shortPipeName.Substring(pipePrefix.Length);
            }
            if (String.IsNullOrEmpty(shortPipeName)) return null;

            string bodyResult = null;
            ManualResetEventSlim done = new ManualResetEventSlim(false);
            NamedPipeClientStream client = new NamedPipeClientStream(".", shortPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            Thread worker = new Thread(delegate()
            {
                try
                {
                    client.Connect(timeoutMs);
                    string reqText =
                        "GET " + route + " HTTP/1.0\r\n" +
                        "Host: localhost\r\n" +
                        "Authorization: Bearer " + secret + "\r\n" +
                        "Connection: close\r\n\r\n";
                    byte[] reqBytes = Encoding.ASCII.GetBytes(reqText);
                    client.Write(reqBytes, 0, reqBytes.Length);
                    client.Flush();

                    using (MemoryStream ms = new MemoryStream())
                    {
                        byte[] buf = new byte[8192];
                        while (true)
                        {
                            int n = client.Read(buf, 0, buf.Length);
                            if (n <= 0) break;
                            ms.Write(buf, 0, n);
                            if (ms.Length > 2 * 1024 * 1024) return;
                        }
                        string rawHttp = Encoding.UTF8.GetString(ms.ToArray());
                        int headerEnd = rawHttp.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        if (headerEnd <= 0) return;
                        string statusLine = rawHttp.Substring(0, rawHttp.IndexOf("\r\n", StringComparison.Ordinal));
                        if (!statusLine.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase) ||
                            statusLine.IndexOf(" 200 ", StringComparison.Ordinal) < 0)
                        {
                            return;
                        }
                        bodyResult = rawHttp.Substring(headerEnd + 4);
                    }
                }
                catch
                {
                }
                finally
                {
                    try { client.Dispose(); } catch { }
                    done.Set();
                }
            });
            worker.IsBackground = true;
            worker.Start();
            if (!done.Wait(timeoutMs + 200))
            {
                try { client.Dispose(); } catch { }
                return null;
            }
            return bodyResult;
        }

        private static bool VerifyLiveNonClaudeMihomoRules(RuntimeLeaseStub lease, int expectedPort)
        {
            if (lease == null || lease.Endpoint == null ||
                String.IsNullOrWhiteSpace(lease.Endpoint.PipePath) ||
                String.IsNullOrWhiteSpace(lease.Endpoint.Secret))
            {
                return false;
            }
            string configsJson = QueryMihomoNamedPipeGetJson(lease.Endpoint.PipePath, lease.Endpoint.Secret, "/configs", 700);
            if (String.IsNullOrEmpty(configsJson)) return false;
            MihomoConfigsResponseStub cfg = DeserializeJson<MihomoConfigsResponseStub>(configsJson);
            if (cfg == null || cfg.MixedPort != expectedPort ||
                !String.Equals(cfg.Mode ?? "", "rule", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string rulesJson = QueryMihomoNamedPipeGetJson(lease.Endpoint.PipePath, lease.Endpoint.Secret, "/rules", 700);
            if (String.IsNullOrEmpty(rulesJson)) return false;
            MihomoRulesResponseStub rulesResp = DeserializeJson<MihomoRulesResponseStub>(rulesJson);
            if (rulesResp == null || rulesResp.Rules == null) return false;

            HashSet<string> activeRejectPayloads = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < rulesResp.Rules.Length; i++)
            {
                MihomoRuleItemStub item = rulesResp.Rules[i];
                if (item != null &&
                    String.Equals(item.Proxy ?? "", "REJECT", StringComparison.OrdinalIgnoreCase) &&
                    !String.IsNullOrWhiteSpace(item.Payload))
                {
                    activeRejectPayloads.Add(item.Payload.Trim());
                }
            }

            string[] requiredRejects = new string[] {
                "claude.ai",
                "anthropic.com",
                "claude.com",
                "claudeusercontent.com",
                "claudemcpcontent.com",
                "160.79.104.0/21",
                "153.61.208.0/20",
                "2607:6bc0::/48"
            };
            for (int i = 0; i < requiredRejects.Length; i++)
            {
                if (!activeRejectPayloads.Contains(requiredRejects[i]))
                {
                    return false;
                }
            }
            return true;
        }

        private static PipeMessage TryFallbackDedicatedOffline(string userDataDir, ShimPolicyFile policy)
        {
            try
            {
                string channelDir = Path.Combine(Path.Combine(userDataDir, "private-proxies"), "antigravity");
                string currentFile = Path.Combine(channelDir, "current.json");
                string runtimeFile = Path.Combine(channelDir, "runtime.json");
                if (!File.Exists(currentFile) || !File.Exists(runtimeFile))
                {
                    return null;
                }
                SavedChannelStub saved = DeserializeJson<SavedChannelStub>(File.ReadAllText(currentFile, Encoding.UTF8));
                RuntimeLeaseStub lease = DeserializeJson<RuntimeLeaseStub>(File.ReadAllText(runtimeFile, Encoding.UTF8));
                if (saved == null || lease == null ||
                    String.IsNullOrWhiteSpace(saved.Revision) ||
                    !String.Equals(saved.Revision, lease.Revision, StringComparison.Ordinal))
                {
                    return null;
                }
                int port = saved.Port > 0 ? saved.Port : (policy != null ? policy.DedicatedPort : 0);
                if (port <= 0 || port > 65535)
                {
                    return null;
                }
                string revisionConfig = Path.Combine(Path.Combine(channelDir, saved.Revision), "config.yaml");
                if (!File.Exists(revisionConfig))
                {
                    return null;
                }
                string yamlText = File.ReadAllText(revisionConfig, Encoding.UTF8);
                if (yamlText.IndexOf("mixed-port: " + port.ToString(), StringComparison.Ordinal) < 0 ||
                    yamlText.IndexOf("sniffer:", StringComparison.Ordinal) < 0 ||
                    yamlText.IndexOf("enable: true", StringComparison.Ordinal) < 0)
                {
                    return null;
                }
                if (!IsGuardMihomoLeaseValid(lease) ||
                    !VerifyLocalTcpPortOwnedByPid(port, lease.Pid) ||
                    !VerifyLiveNonClaudeMihomoRules(lease, port) ||
                    !IsLocalPortListening(port, 500))
                {
                    return null;
                }
                string hostPort = "127.0.0.1:" + port.ToString();
                PipeMessage offline = new PipeMessage();
                offline.Ok = true;
                offline.SessionId = "offline-" + Guid.NewGuid().ToString("N");
                offline.HttpProxy = "http://" + hostPort;
                offline.SocksProxy = "socks5h://" + hostPort;
                offline.NoProxy = "localhost,127.0.0.1,::1";
                offline.Strict = false;
                return offline;
            }
            catch
            {
                return null;
            }
        }

        private static List<KeyValuePair<string, string>> ReadRawProcessEnvironment(
            out List<KeyValuePair<string, string>> hiddenDriveVars)
        {
            hiddenDriveVars = new List<KeyValuePair<string, string>>();
            List<KeyValuePair<string, string>> normalVars = new List<KeyValuePair<string, string>>();
            IntPtr block = GetEnvironmentStringsW();
            if (block == IntPtr.Zero) return normalVars;
            try
            {
                long ptr = block.ToInt64();
                while (true)
                {
                    string entry = Marshal.PtrToStringUni(new IntPtr(ptr));
                    if (String.IsNullOrEmpty(entry)) break;
                    ptr += ((long)entry.Length + 1L) * 2L;
                    if (entry[0] == '=')
                    {
                        int secondEq = entry.IndexOf('=', 1);
                        if (secondEq > 1)
                        {
                            hiddenDriveVars.Add(new KeyValuePair<string, string>(
                                entry.Substring(0, secondEq),
                                entry.Substring(secondEq + 1)));
                        }
                        continue;
                    }
                    int eq = entry.IndexOf('=');
                    if (eq > 0)
                    {
                        normalVars.Add(new KeyValuePair<string, string>(
                            entry.Substring(0, eq),
                            entry.Substring(eq + 1)));
                    }
                }
            }
            finally
            {
                FreeEnvironmentStringsW(block);
            }
            return normalVars;
        }

        private static IntPtr BuildUnicodeEnvironmentBlock(PipeMessage lease, string channel, int nextDepth)
        {
            List<KeyValuePair<string, string>> hiddenDriveVars;
            List<KeyValuePair<string, string>> rawVars = ReadRawProcessEnvironment(out hiddenDriveVars);

            SortedDictionary<string, KeyValuePair<string, string>> envMap =
                new SortedDictionary<string, KeyValuePair<string, string>>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < rawVars.Count; i++)
            {
                string k = rawVars[i].Key;
                string v = rawVars[i].Value;
                if (String.IsNullOrEmpty(k) || v == null) continue;
                envMap[k] = new KeyValuePair<string, string>(k, v);
            }

            string httpProxy = lease.HttpProxy ?? "";
            string socksProxy = lease.SocksProxy ?? "";
            string noProxy = String.IsNullOrEmpty(lease.NoProxy) ? "localhost,127.0.0.1,::1" : lease.NoProxy;

            // Strip any conflicting or higher-precedence proxy / httpoxy environment variables from parent shell
            string[] clearKeys = new string[] {
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "WS_PROXY",
                "WSS_PROXY",
                "GRPC_PROXY",
                "NO_PROXY",
                "npm_config_proxy",
                "npm_config_http_proxy",
                "npm_config_https_proxy",
                "npm_config_no_proxy",
                "npm_config_noproxy",
                "GLOBAL_AGENT_HTTP_PROXY",
                "GLOBAL_AGENT_HTTPS_PROXY",
                "GLOBAL_AGENT_NO_PROXY",
                "GLOBAL_AGENT_ENVIRONMENT_VARIABLE_NAMESPACE",
                "BUN_CONFIG_PROXY",
                "REQUEST_METHOD"
            };
            for (int i = 0; i < clearKeys.Length; i++)
            {
                envMap.Remove(clearKeys[i]);
            }

            // Single canonical uppercase entry per variable in Win32 environment block (prevents .NET ProcessStartInfo ArgumentException)
            envMap["HTTP_PROXY"] = new KeyValuePair<string, string>("HTTP_PROXY", httpProxy);
            envMap["HTTPS_PROXY"] = new KeyValuePair<string, string>("HTTPS_PROXY", httpProxy);
            envMap["ALL_PROXY"] = new KeyValuePair<string, string>("ALL_PROXY", socksProxy);
            envMap["WS_PROXY"] = new KeyValuePair<string, string>("WS_PROXY", httpProxy);
            envMap["WSS_PROXY"] = new KeyValuePair<string, string>("WSS_PROXY", httpProxy);
            envMap["GRPC_PROXY"] = new KeyValuePair<string, string>("GRPC_PROXY", httpProxy);
            envMap["NO_PROXY"] = new KeyValuePair<string, string>("NO_PROXY", noProxy);
            envMap["NODE_USE_ENV_PROXY"] = new KeyValuePair<string, string>("NODE_USE_ENV_PROXY", "1");
            envMap["GUARD_CLI_SESSION_ID"] = new KeyValuePair<string, string>("GUARD_CLI_SESSION_ID", lease.SessionId ?? "");
            envMap["GUARD_CLI_CHANNEL"] = new KeyValuePair<string, string>("GUARD_CLI_CHANNEL", channel ?? "");
            envMap["GUARD_CLI_SHIM_DEPTH"] = new KeyValuePair<string, string>("GUARD_CLI_SHIM_DEPTH", nextDepth.ToString());

            List<KeyValuePair<string, string>> finalVars = new List<KeyValuePair<string, string>>();
            for (int i = 0; i < hiddenDriveVars.Count; i++)
            {
                finalVars.Add(hiddenDriveVars[i]);
            }
            foreach (KeyValuePair<string, KeyValuePair<string, string>> kv in envMap)
            {
                finalVars.Add(kv.Value);
            }

            finalVars.Sort(delegate(KeyValuePair<string, string> a, KeyValuePair<string, string> b)
            {
                return String.Compare(a.Key, b.Key, StringComparison.OrdinalIgnoreCase);
            });

            StringBuilder sb = new StringBuilder(8192);
            for (int i = 0; i < finalVars.Count; i++)
            {
                sb.Append(finalVars[i].Key);
                sb.Append('=');
                sb.Append(finalVars[i].Value ?? "");
                sb.Append('\0');
            }
            sb.Append('\0');

            byte[] unicodeBytes = Encoding.Unicode.GetBytes(sb.ToString());
            IntPtr ptr = Marshal.AllocHGlobal(unicodeBytes.Length);
            Marshal.Copy(unicodeBytes, 0, ptr, unicodeBytes.Length);
            return ptr;
        }

        private static string ReadTextFileAutoEncoding(string filePath)
        {
            byte[] raw = File.ReadAllBytes(filePath);
            try
            {
                UTF8Encoding strictUtf8 = new UTF8Encoding(false, true);
                string text = strictUtf8.GetString(raw);
                if (text.Length > 0 && text[0] == '\uFEFF')
                {
                    text = text.Substring(1);
                }
                return text;
            }
            catch
            {
                return Encoding.Default.GetString(raw);
            }
        }

        private static bool IsPureStandardNpmCmdShimContent(string content)
        {
            string[] lines = content.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length == 0 || lines.Length > 25) return false;
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0) continue;
                string upper = line.ToUpperInvariant();
                if (upper == "@ECHO OFF" ||
                    upper == "ECHO OFF" ||
                    upper == "GOTO START" ||
                    upper == "@GOTO START" ||
                    upper == ":FIND_DP0" ||
                    upper == "CALL :FIND_DP0" ||
                    upper == "@CALL :FIND_DP0" ||
                    upper == "SET DP0=%~DP0" ||
                    upper == "@SET DP0=%~DP0" ||
                    upper == "SET \"DP0=%~DP0\"" ||
                    upper == "@SET \"DP0=%~DP0\"" ||
                    upper == "EXIT /B" ||
                    upper == "@EXIT /B" ||
                    upper == ":START" ||
                    upper == "SETLOCAL" ||
                    upper == "@SETLOCAL" ||
                    upper.StartsWith("REM ") ||
                    upper == "REM" ||
                    upper.StartsWith("::") ||
                    upper.StartsWith("@IF EXIST \"%DP0%\\NODE.EXE\"") ||
                    upper.StartsWith("IF EXIST \"%DP0%\\NODE.EXE\"") ||
                    upper == ") ELSE (" ||
                    upper == ")" ||
                    upper == "@SET \"_PROG=NODE\"" ||
                    upper == "SET \"_PROG=NODE\"" ||
                    upper.StartsWith("@SET \"_PROG=%DP0%\\NODE.EXE\"") ||
                    upper.StartsWith("SET \"_PROG=%DP0%\\NODE.EXE\"") ||
                    upper.StartsWith("@SET PATHEXT=") ||
                    upper.StartsWith("SET PATHEXT=") ||
                    upper.StartsWith("ENDLOCAL & GOTO #_UNDEFINED_#") ||
                    upper.StartsWith("\"%_PROG%\" ") ||
                    upper.StartsWith("\"%DP0%\\NODE.EXE\" "))
                {
                    continue;
                }
                return false;
            }
            return true;
        }

        private static bool TryUnwrapNodeCmdShim(
            string cmdFilePath,
            string shimsDir,
            string selfExePath,
            string rawTail,
            out string applicationName,
            out string fullCommandLine)
        {
            applicationName = null;
            fullCommandLine = null;
            try
            {
                FileInfo fi = new FileInfo(cmdFilePath);
                if (!fi.Exists || fi.Length > 16384) return false;
                string content = ReadTextFileAutoEncoding(cmdFilePath);
                if (!IsPureStandardNpmCmdShimContent(content))
                {
                    return false;
                }
                string dp0 = (Path.GetDirectoryName(cmdFilePath) ?? "").TrimEnd('\\', '/');

                int progMarker = content.LastIndexOf("\"%_prog%\"", StringComparison.OrdinalIgnoreCase);
                if (progMarker >= 0)
                {
                    int tailStar = content.IndexOf("%*", progMarker, StringComparison.Ordinal);
                    if (tailStar > progMarker)
                    {
                        string between = content.Substring(progMarker + "\"%_prog%\"".Length, tailStar - (progMarker + "\"%_prog%\"".Length)).Trim();
                        if (between.StartsWith("\"") && between.EndsWith("\"") && between.IndexOf('"', 1) == between.Length - 1)
                        {
                            string rawScript = between.Substring(1, between.Length - 2);
                            rawScript = rawScript
                                .Replace("%dp0%\\", dp0 + "\\")
                                .Replace("%dp0%/", dp0 + "\\")
                                .Replace("%dp0%", dp0 + "\\")
                                .Replace("%~dp0", dp0 + "\\");
                            string fullScript = Path.GetFullPath(rawScript);
                            if (File.Exists(fullScript))
                            {
                                string bundledNode = Path.Combine(dp0, "node.exe");
                                string nodeExe = File.Exists(bundledNode)
                                    ? bundledNode
                                    : ResolveRealExecutable("node", shimsDir, selfExePath, false, null, new string[] { ".exe" });
                                if (!String.IsNullOrEmpty(nodeExe) && File.Exists(nodeExe))
                                {
                                    applicationName = nodeExe;
                                    fullCommandLine = "\"" + nodeExe + "\" \"" + fullScript + "\"" + rawTail;
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static string EscapeArgForCmdExe(string arg)
        {
            if (arg == null || arg.Length == 0) return "\"\"";
            StringBuilder sb = new StringBuilder(arg.Length + 24);
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    // Double any preceding backslashes for downstream MSVC CRT / CommandLineToArgvW, then emit "" to keep cmd.exe quote parity balanced
                    for (int b = 0; b < backslashes * 2; b++) sb.Append('\\');
                    backslashes = 0;
                    sb.Append("\"\"");
                }
                else if (c == '%')
                {
                    for (int b = 0; b < backslashes; b++) sb.Append('\\');
                    backslashes = 0;
                    // Temporarily exit quote mode to caret-escape % so cmd.exe /c never expands %VAR%, while CRT merges adjacent segments
                    sb.Append("\"^%\"");
                }
                else
                {
                    for (int b = 0; b < backslashes; b++) sb.Append('\\');
                    backslashes = 0;
                    sb.Append(c);
                }
            }
            // Double trailing backslashes before closing quote so downstream CRT never treats \" as an unclosed literal quote
            for (int b = 0; b < backslashes * 2; b++) sb.Append('\\');
            sb.Append('"');
            return sb.ToString();
        }

        private static bool TryBuildChildLaunchCommand(
            string targetPath,
            string shimsDir,
            string selfExePath,
            string rawTail,
            string[] parsedArgv,
            out string applicationName,
            out string fullCommandLine,
            out string buildError)
        {
            applicationName = null;
            fullCommandLine = null;
            buildError = null;
            string ext = (Path.GetExtension(targetPath) ?? "").ToLowerInvariant();
            if (ext == ".cmd" || ext == ".bat")
            {
                if (TryUnwrapNodeCmdShim(targetPath, shimsDir, selfExePath, rawTail, out applicationName, out fullCommandLine))
                {
                    return true;
                }
                StringBuilder cmdArgs = new StringBuilder();
                if (parsedArgv != null)
                {
                    for (int i = 1; i < parsedArgv.Length; i++)
                    {
                        string a = parsedArgv[i] ?? "";
                        if (a.IndexOf('\r') >= 0 || a.IndexOf('\n') >= 0)
                        {
                            buildError = "目标批处理脚本 (.cmd/.bat) 不支持包含换行符的参数，请改用原生可执行文件或标准 Node CLI。";
                            return false;
                        }
                        cmdArgs.Append(' ');
                        cmdArgs.Append(EscapeArgForCmdExe(a));
                    }
                }
                string comspec = Environment.GetEnvironmentVariable("ComSpec");
                if (String.IsNullOrEmpty(comspec) || !File.Exists(comspec))
                {
                    comspec = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                }
                applicationName = comspec;
                fullCommandLine = "\"" + comspec + "\" /d /s /c \"\"" + targetPath + "\"" + cmdArgs.ToString() + "\"";
                return true;
            }
            if (ext == ".ps1")
            {
                string psExe = null;
                try
                {
                    string scriptHead = ReadTextFileAutoEncoding(targetPath);
                    if (scriptHead.IndexOf("#requires -version 7", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        psExe = ResolveRealExecutable("pwsh", shimsDir, selfExePath, false, null, new string[] { ".exe" });
                    }
                }
                catch
                {
                }
                if (String.IsNullOrEmpty(psExe) || !File.Exists(psExe))
                {
                    string candidatePwsh = ResolveRealExecutable("pwsh", shimsDir, selfExePath, false, null, new string[] { ".exe" });
                    psExe = (!String.IsNullOrEmpty(candidatePwsh) && File.Exists(candidatePwsh))
                        ? candidatePwsh
                        : Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
                }
                applicationName = psExe;
                fullCommandLine = "\"" + psExe + "\" -NoProfile -ExecutionPolicy Bypass -File \"" + targetPath + "\"" + rawTail;
                return true;
            }
            applicationName = targetPath;
            fullCommandLine = "\"" + targetPath + "\"" + rawTail;
            return true;
        }

        private static int Main()
        {
            try
            {
                Console.OutputEncoding = new UTF8Encoding(false);
            }
            catch
            {
            }

            int shimDepth = 0;
            int.TryParse(Environment.GetEnvironmentVariable("GUARD_CLI_SHIM_DEPTH") ?? "0", out shimDepth);
            if (shimDepth >= 3)
            {
                WriteGuardError("检测到 CLI 垫片递归自调用，已中止执行以防进程风暴。");
                return 126;
            }

            string selfExePath;
            try
            {
                selfExePath = Process.GetCurrentProcess().MainModule.FileName;
            }
            catch
            {
                selfExePath = typeof(Program).Assembly.Location;
            }

            string shimsDir = Path.GetDirectoryName(selfExePath) ?? "";
            string userDataDir = Path.GetDirectoryName(shimsDir) ?? "";
            string cmdName = (Path.GetFileNameWithoutExtension(selfExePath) ?? "").Trim().ToLowerInvariant();
            if (String.IsNullOrEmpty(cmdName))
            {
                WriteGuardError("无法识别 CLI 命令垫片名称");
                return 126;
            }

            bool forceClaudeStrict = cmdName == "claude" || cmdName.StartsWith("claude-");
            ShimPolicyFile policy = null;
            string policyPath = Path.Combine(shimsDir, cmdName + ".policy.json");
            if (File.Exists(policyPath))
            {
                try
                {
                    policy = DeserializeJson<ShimPolicyFile>(File.ReadAllText(policyPath, Encoding.UTF8));
                }
                catch
                {
                    policy = null;
                }
            }

            if (!forceClaudeStrict && (policy == null || policy.Schema != 1))
            {
                WriteGuardError("命令 \"" + cmdName + "\" 的代理策略元数据缺失或已损坏，请打开代理地区卫士重新同步 CLI 接管配置。");
                return 126;
            }

            bool isStrict = forceClaudeStrict || (policy != null && (policy.Strict || policy.Channel == "claude"));
            string channel = isStrict ? "claude" : "antigravity";
            string customDesktopExe = policy != null ? policy.CustomDesktopExePath : null;

            string rawCmdLine = Marshal.PtrToStringUni(GetCommandLineW()) ?? "";
            string[] parsedArgv = ParseCommandLineArgs(rawCmdLine);
            string rawTail = ExtractRawArgumentsTail(rawCmdLine);
            string[] allSettingsArgs = ExtractAllSettingsArgs(parsedArgv);
            string settingsPathArg = allSettingsArgs.Length > 0 ? allSettingsArgs[allSettingsArgs.Length - 1] : "";
            string envClaudeConfigDir = Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR") ?? "";
            string envAnthropicBaseUrl = Environment.GetEnvironmentVariable("ANTHROPIC_BASE_URL") ?? "";
            string envNodeOptions = Environment.GetEnvironmentVariable("NODE_OPTIONS") ?? "";

            if (isStrict)
            {
                if (envNodeOptions.IndexOf("--no-use-env-proxy", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    WriteGuardError("检测到 NODE_OPTIONS 包含 --no-use-env-proxy，会导致代理失效泄露流量，已阻断启动。");
                    return 126;
                }
                if (IsLoopbackEndpointUrl(envAnthropicBaseUrl))
                {
                    WriteGuardError("检测到 ANTHROPIC_BASE_URL 指向本地回环地址 (" + envAnthropicBaseUrl + ")，可能绕过专属锁区通道，已阻断启动。");
                    return 126;
                }
            }

            string targetPath = ResolveRealExecutable(cmdName, shimsDir, selfExePath, isStrict, customDesktopExe, null);
            if (String.IsNullOrEmpty(targetPath))
            {
                WriteGuardError("未在本机 PATH 中找到真实的 \"" + cmdName + "\" 可执行文件，请先确认该 CLI 已正确安装。");
                return 127;
            }

            string appName;
            string childCmdLineStr;
            string buildErr;
            if (!TryBuildChildLaunchCommand(targetPath, shimsDir, selfExePath, rawTail, parsedArgv, out appName, out childCmdLineStr, out buildErr))
            {
                WriteGuardError(buildErr ?? "构造子进程启动命令失败");
                return 126;
            }

            NamedPipeClientStream pipe = null;
            StreamReader pipeReader = null;
            StreamWriter pipeWriter = null;
            object writeLock = new object();
            PipeMessage lease = null;

            string endpointFile = Path.Combine(userDataDir, "cli-session-endpoint.json");
            SessionEndpointFile endpoint = null;
            if (File.Exists(endpointFile))
            {
                try
                {
                    endpoint = DeserializeJson<SessionEndpointFile>(File.ReadAllText(endpointFile, Encoding.UTF8));
                }
                catch
                {
                    endpoint = null;
                }
            }

            if (endpoint != null &&
                !String.IsNullOrEmpty(endpoint.PipeName) &&
                !String.IsNullOrEmpty(endpoint.Token) &&
                IsPidAlive(endpoint.Pid))
            {
                NamedPipeServerStream proofServer = null;
                try
                {
                    int currentPid = Process.GetCurrentProcess().Id;
                    string proofNonce = Guid.NewGuid().ToString("N");
                    string proofPipeShortName = "guard-cli-proof-" + currentPid.ToString() + "-" + proofNonce;
                    PipeSecurity pipeSec = null;
                    try
                    {
                        WindowsIdentity winId = WindowsIdentity.GetCurrent();
                        SecurityIdentifier userSid = winId != null ? winId.User : null;
                        if (userSid != null)
                        {
                            pipeSec = new PipeSecurity();
                            pipeSec.AddAccessRule(new PipeAccessRule(userSid, PipeAccessRights.FullControl, AccessControlType.Allow));
                        }
                    }
                    catch
                    {
                        pipeSec = null;
                    }

                    proofServer = pipeSec != null
                        ? new NamedPipeServerStream(
                            proofPipeShortName,
                            PipeDirection.InOut,
                            1,
                            PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous,
                            256,
                            256,
                            pipeSec)
                        : new NamedPipeServerStream(
                            proofPipeShortName,
                            PipeDirection.InOut,
                            1,
                            PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous);

                    NamedPipeServerStream capturedProofServer = proofServer;
                    byte[] proofPayload = Encoding.ASCII.GetBytes(proofNonce + "\n");
                    Thread proofServeThread = new Thread(delegate()
                    {
                        try
                        {
                            capturedProofServer.WaitForConnection();
                            capturedProofServer.Write(proofPayload, 0, proofPayload.Length);
                            capturedProofServer.Flush();
                            // Brief pause so client finishes reading before handle teardown
                            Thread.Sleep(50);
                        }
                        catch
                        {
                        }
                    });
                    proofServeThread.IsBackground = true;
                    proofServeThread.Start();

                    pipe = new NamedPipeClientStream(".", endpoint.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                    pipe.Connect(1500);
                    UTF8Encoding utf8NoBom = new UTF8Encoding(false);
                    pipeReader = new StreamReader(pipe, utf8NoBom, false, 4096, true);
                    pipeWriter = new StreamWriter(pipe, utf8NoBom, 4096, true);
                    pipeWriter.AutoFlush = true;

                    PipeMessage req = new PipeMessage();
                    req.Type = "acquire";
                    req.Token = endpoint.Token;
                    req.Command = cmdName;
                    req.Channel = channel;
                    req.ShimPid = currentPid;
                    req.TargetPath = targetPath;
                    req.Cwd = Environment.CurrentDirectory;
                    req.SettingsPath = settingsPathArg;
                    if (allSettingsArgs.Length > 0)
                    {
                        req.SettingsPaths = allSettingsArgs;
                    }
                    req.ClaudeConfigDir = envClaudeConfigDir;
                    req.AnthropicBaseUrl = envAnthropicBaseUrl;
                    req.NodeOptions = envNodeOptions;
                    req.ProofPipeName = proofPipeShortName;
                    req.ProofNonce = proofNonce;

                    pipeWriter.WriteLine(SerializeJson(req));

                    string respLine = null;
                    Exception readErr = null;
                    ManualResetEventSlim readDone = new ManualResetEventSlim(false);
                    Thread acquireReadThread = new Thread(delegate()
                    {
                        try
                        {
                            respLine = pipeReader.ReadLine();
                        }
                        catch (Exception ex)
                        {
                            readErr = ex;
                        }
                        finally
                        {
                            readDone.Set();
                        }
                    });
                    acquireReadThread.IsBackground = true;
                    acquireReadThread.Start();

                    if (!readDone.Wait(22000))
                    {
                        try { pipe.Dispose(); } catch { }
                        WriteGuardError("等待代理地区卫士完成启动前安全校验超时，已阻断启动。");
                        return 126;
                    }
                    if (readErr != null || String.IsNullOrEmpty(respLine))
                    {
                        try { pipe.Dispose(); } catch { }
                        pipe = null;
                    }
                    else
                    {
                        lease = DeserializeJson<PipeMessage>(respLine);
                    }
                }
                catch
                {
                    if (pipe != null)
                    {
                        try { pipe.Dispose(); } catch { }
                        pipe = null;
                    }
                }
                finally
                {
                    if (proofServer != null)
                    {
                        try { proofServer.Dispose(); } catch { }
                    }
                }
            }

            if (lease == null)
            {
                if (isStrict)
                {
                    WriteGuardError("代理地区卫士未运行，已阻断 " + cmdName + " 启动以防流量泄露。请先启动代理地区卫士并完成节点三重校验。");
                    return 126;
                }
                lease = TryFallbackDedicatedOffline(userDataDir, policy);
                if (lease == null)
                {
                    WriteGuardError("专属代理通道尚未就绪，请先打开代理地区卫士并为专属代理选择节点。");
                    return 126;
                }
            }

            if (!lease.Ok)
            {
                if (pipe != null)
                {
                    try { pipe.Dispose(); } catch { }
                }
                WriteGuardError(String.IsNullOrEmpty(lease.Error) ? ("启动 " + cmdName + " 被安全策略拦截") : lease.Error);
                return 126;
            }

            isStrict = isStrict || lease.Strict;
            if (isStrict && pipe == null)
            {
                WriteGuardError("严格守护会话未能建立实时熔断通道，已阻断启动。");
                return 126;
            }

            if (String.IsNullOrEmpty(lease.HttpProxy) || String.IsNullOrEmpty(lease.SocksProxy))
            {
                if (pipe != null)
                {
                    try { pipe.Dispose(); } catch { }
                }
                WriteGuardError("未分配有效的本地专属代理端口，已阻断启动。");
                return 126;
            }

            IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null);
            if (hJob == IntPtr.Zero)
            {
                if (pipe != null) { try { pipe.Dispose(); } catch { } }
                WriteGuardError("无法创建进程保护作业对象 (Win32 Error " + Marshal.GetLastWin32Error() + ")");
                return 126;
            }

            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jobInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            jobInfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, ref jobInfo, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION))))
            {
                int err = Marshal.GetLastWin32Error();
                CloseHandle(hJob);
                if (pipe != null) { try { pipe.Dispose(); } catch { } }
                WriteGuardError("无法配置进程保护作业对象 (Win32 Error " + err + ")");
                return 126;
            }

            s_ctrlHandler = delegate(int ctrlType)
            {
                if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT)
                {
                    return true;
                }
                return false;
            };
            SetConsoleCtrlHandler(s_ctrlHandler, true);

            IntPtr envBlock = BuildUnicodeEnvironmentBlock(lease, channel, shimDepth + 1);
            STARTUPINFO si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
            IntPtr stdIn = GetStdHandle(STD_INPUT_HANDLE);
            IntPtr stdOut = GetStdHandle(STD_OUTPUT_HANDLE);
            IntPtr stdErr = GetStdHandle(STD_ERROR_HANDLE);
            if (stdIn != INVALID_HANDLE_VALUE || stdOut != INVALID_HANDLE_VALUE || stdErr != INVALID_HANDLE_VALUE)
            {
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdInput = stdIn != INVALID_HANDLE_VALUE ? stdIn : IntPtr.Zero;
                si.hStdOutput = stdOut != INVALID_HANDLE_VALUE ? stdOut : IntPtr.Zero;
                si.hStdError = stdErr != INVALID_HANDLE_VALUE ? stdErr : IntPtr.Zero;
            }
            PROCESS_INFORMATION pi;

            bool created;
            try
            {
                StringBuilder mutableCmd = new StringBuilder(childCmdLineStr);
                created = CreateProcessW(
                    appName,
                    mutableCmd,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    true,
                    CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                    envBlock,
                    null,
                    ref si,
                    out pi);
            }
            finally
            {
                Marshal.FreeHGlobal(envBlock);
            }

            if (!created)
            {
                int err = Marshal.GetLastWin32Error();
                CloseHandle(hJob);
                if (pipe != null) { try { pipe.Dispose(); } catch { } }
                WriteGuardError("启动 \"" + targetPath + "\" 失败 (Win32 Error " + err + ")");
                return 126;
            }

            if (!AssignProcessToJobObject(hJob, pi.hProcess))
            {
                int err = Marshal.GetLastWin32Error();
                TerminateProcess(pi.hProcess, 126);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                CloseHandle(hJob);
                if (pipe != null) { try { pipe.Dispose(); } catch { } }
                WriteGuardError("绑定进程保护作业对象失败，已安全中止启动 (Win32 Error " + err + ")");
                return 126;
            }

            if (pipe != null && pipeWriter != null)
            {
                try
                {
                    PipeMessage startedMsg = new PipeMessage();
                    startedMsg.Type = "started";
                    startedMsg.SessionId = lease.SessionId;
                    startedMsg.ChildPid = pi.dwProcessId;
                    lock (writeLock)
                    {
                        pipeWriter.WriteLine(SerializeJson(startedMsg));
                    }
                }
                catch
                {
                    if (isStrict)
                    {
                        TerminateJobObject(hJob, 126);
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                        CloseHandle(hJob);
                        try { pipe.Dispose(); } catch { }
                        WriteGuardError("守护会话连接中断，已中止启动以防流量泄露。");
                        return 126;
                    }
                }

                StreamReader watchReader = pipeReader;
                IntPtr watchJob = hJob;
                bool watchStrict = isStrict;
                ManualResetEventSlim watcherArmed = new ManualResetEventSlim(false);
                Thread pipeWatchThread = new Thread(delegate()
                {
                    watcherArmed.Set();
                    try
                    {
                        while (!s_childExited)
                        {
                            string line = watchReader.ReadLine();
                            if (line == null) break;
                            PipeMessage incoming = null;
                            try { incoming = DeserializeJson<PipeMessage>(line); } catch { incoming = null; }
                            if (incoming != null && incoming.Type == "kill")
                            {
                                s_terminatedByGuard = true;
                                // CRITICAL: Terminate the Win32 Job Object FIRST before touching Console.Error so QuickEdit or blocked stderr never stalls circuit-breaker termination
                                TerminateJobObject(watchJob, 137);
                                string reason = String.IsNullOrEmpty(incoming.Reason) ? "触发安全保护熔断" : incoming.Reason;
                                WriteGuardErrorBounded("已终止 " + cmdName + " 会话：" + reason, 150);
                                return;
                            }
                        }
                    }
                    catch
                    {
                    }

                    if (!s_childExited && watchStrict && !s_terminatedByGuard)
                    {
                        s_terminatedByGuard = true;
                        TerminateJobObject(watchJob, 137);
                        WriteGuardErrorBounded("守护服务连接已断开，已同步终止 Claude CLI 会话以防裸奔。", 150);
                    }
                });
                pipeWatchThread.IsBackground = true;
                pipeWatchThread.Start();
                watcherArmed.Wait(500);
            }

            if (s_terminatedByGuard)
            {
                TerminateJobObject(hJob, 137);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                CloseHandle(hJob);
                if (pipe != null) { try { pipe.Dispose(); } catch { } }
                return 137;
            }

            ResumeThread(pi.hThread);
            CloseHandle(pi.hThread);

            WaitForSingleObject(pi.hProcess, INFINITE);
            s_childExited = true;

            uint rawExitCode = 0;
            if (!GetExitCodeProcess(pi.hProcess, out rawExitCode))
            {
                rawExitCode = 1;
            }
            if (s_terminatedByGuard && rawExitCode == 0)
            {
                rawExitCode = 137;
            }

            if (pipe != null && pipeWriter != null && !s_terminatedByGuard)
            {
                try
                {
                    PipeMessage exitedMsg = new PipeMessage();
                    exitedMsg.Type = "exited";
                    exitedMsg.SessionId = lease.SessionId;
                    exitedMsg.ExitCode = unchecked((int)rawExitCode);
                    lock (writeLock)
                    {
                        pipeWriter.WriteLine(SerializeJson(exitedMsg));
                    }
                }
                catch
                {
                }
            }

            if (pipe != null)
            {
                try { pipe.Dispose(); } catch { }
            }

            CloseHandle(pi.hProcess);
            CloseHandle(hJob);
            return unchecked((int)rawExitCode);
        }
    }
}
