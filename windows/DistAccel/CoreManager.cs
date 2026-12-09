using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DistAccel;

public sealed class CoreException : Exception
{
    public CoreException(string message) : base(message) { }
}

public sealed record ConnInfo(string Id, long Upload, long Download);

/// <summary>負責啟動／停止 mihomo 核心（core\distaccel-core.exe）。</summary>
public sealed class CoreManager
{
    private static readonly string CoreExe =
        Path.Combine(AppContext.BaseDirectory, "core", "distaccel-core.exe");
    private static readonly string HomeDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DistAccel", "core");

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(6) };
    private readonly Queue<string> _log = new();
    private readonly object _logLock = new();
    private readonly JobObject _job = new();

    private Process? _process;
    private int _apiPort;
    private string _secret = "";
    private bool _stopping;

    /// <summary>核心意外結束時觸發（參數是最後幾行記錄）。使用者自己按停止不會觸發。</summary>
    public event Action<string>? Exited;

    public bool IsRunning => _process is { HasExited: false };

    public async Task StartAsync(string serverYaml)
    {
        if (IsRunning) return;
        if (!File.Exists(CoreExe))
            throw new CoreException("找不到加速核心（core\\distaccel-core.exe），請重新解壓縮完整的程式資料夾。");

        Directory.CreateDirectory(HomeDir);
        _apiPort = GetFreePort();
        _secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

        // 核心的控制介面只開在本機，並且要密碼
        var yaml = $"external-controller: 127.0.0.1:{_apiPort}\nsecret: \"{_secret}\"\n" + serverYaml;
        var configPath = Path.Combine(HomeDir, "config.yaml");
        await File.WriteAllTextAsync(configPath, yaml, new UTF8Encoding(false));

        lock (_logLock) _log.Clear();
        _stopping = false;

        var psi = new ProcessStartInfo(CoreExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(CoreExe)!,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-d");
        psi.ArgumentList.Add(HomeDir);
        psi.ArgumentList.Add("-f");
        psi.ArgumentList.Add(configPath);

        var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
        p.OutputDataReceived += (_, e) => AddLog(e.Data);
        p.ErrorDataReceived += (_, e) => AddLog(e.Data);
        p.Exited += (_, _) =>
        {
            if (!_stopping) Exited?.Invoke(LastLog());
        };

        try
        {
            p.Start();
        }
        catch (Exception ex)
        {
            throw new CoreException("無法啟動加速核心：" + ex.Message);
        }
        _job.Add(p); // 這個程式被關掉（就算是當機）時，核心也會一起被關掉
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        _process = p;

        // 等核心準備好（最多 15 秒）
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (DateTime.UtcNow < deadline)
            {
                if (p.HasExited)
                {
                    _process = null;
                    throw new CoreException("加速核心啟動失敗：\n" + LastLog());
                }
                if (await PingApiAsync()) return;
                await Task.Delay(300);
            }

            Stop();
            throw new CoreException("加速核心啟動逾時：\n" + LastLog());
        }
        finally
        {
            // 核心啟動時已經讀進記憶體了；設定檔裡有連線金鑰，不留在硬碟上
            TryDelete(configPath);
        }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch { /* 被占用就算了，下次啟動會覆蓋 */ }
    }

    public void Stop()
    {
        var p = _process;
        _process = null;
        if (p is null) return;
        _stopping = true;
        try
        {
            if (!p.HasExited)
            {
                p.Kill(entireProcessTree: true);
                p.WaitForExit(3000);
            }
        }
        catch
        {
            // 已經結束了
        }
        finally
        {
            p.Dispose();
        }
    }

    /// <summary>測試到香港節點的延遲（毫秒）；失敗回傳 null。</summary>
    public async Task<int?> GetDelayAsync(string proxyName)
    {
        if (!IsRunning) return null;
        try
        {
            var url = $"http://127.0.0.1:{_apiPort}/proxies/{Uri.EscapeDataString(proxyName)}/delay" +
                      "?timeout=3000&url=" + Uri.EscapeDataString("https://www.gstatic.com/generate_204");
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _secret);
            using var resp = await _http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            return doc.RootElement.TryGetProperty("delay", out var d) && d.ValueKind == JsonValueKind.Number
                ? d.GetInt32()
                : (int?)null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>目前走加速節點的連線（累計上傳／下載位元組）；失敗回傳 null。</summary>
    public async Task<List<ConnInfo>?> GetProxyConnectionsAsync(string proxyName)
    {
        if (!IsRunning) return null;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{_apiPort}/connections");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _secret);
            using var resp = await _http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());

            var list = new List<ConnInfo>();
            if (!doc.RootElement.TryGetProperty("connections", out var conns) || conns.ValueKind != JsonValueKind.Array)
                return list;

            foreach (var c in conns.EnumerateArray())
            {
                var viaProxy = c.TryGetProperty("chains", out var chains) &&
                               chains.ValueKind == JsonValueKind.Array &&
                               chains.EnumerateArray().Any(x => x.GetString() == proxyName);
                if (!viaProxy) continue;
                list.Add(new ConnInfo(
                    c.GetProperty("id").GetString() ?? "",
                    c.TryGetProperty("upload", out var up) ? up.GetInt64() : 0,
                    c.TryGetProperty("download", out var down) ? down.GetInt64() : 0));
            }
            return list;
        }
        catch
        {
            return null;
        }
    }

    private async Task<bool> PingApiAsync()
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{_apiPort}/version");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _secret);
            using var resp = await _http.SendAsync(req);
            return resp.StatusCode == HttpStatusCode.OK;
        }
        catch
        {
            return false;
        }
    }

    private void AddLog(string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return;
        lock (_logLock)
        {
            _log.Enqueue(line);
            while (_log.Count > 8) _log.Dequeue();
        }
    }

    private string LastLog()
    {
        lock (_logLock) return string.Join("\n", _log.TakeLast(4));
    }

    private static int GetFreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }
}

/// <summary>Windows Job Object：主程式結束時自動把子程式一起結束。</summary>
internal sealed class JobObject
{
    private readonly IntPtr _handle;

    public JobObject()
    {
        _handle = CreateJobObject(IntPtr.Zero, null);
        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = 0x2000, // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            },
        };
        var length = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        var ptr = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            SetInformationJobObject(_handle, 9 /* JobObjectExtendedLimitInformation */, ptr, (uint)length);
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    public void Add(Process p)
    {
        try { AssignProcessToJobObject(_handle, p.Handle); } catch { /* 不影響主要功能 */ }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll")]
    private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, IntPtr lpInfo, uint cbInfoLength);

    [DllImport("kernel32.dll")]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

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
}
