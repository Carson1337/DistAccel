using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace DistAccel;

public partial class MainWindow : Window
{
    private readonly ApiClient _api = new();
    private readonly CoreManager _core = new();
    private readonly DispatcherTimer _latencyTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private readonly DispatcherTimer _trafficTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly DispatcherTimer _heartbeatTimer = new() { Interval = TimeSpan.FromSeconds(10) };

    private string? _token;
    private ConfigResponse? _config;
    private bool _busy;
    private readonly string _version;

    // 回報給後台：這次連線的 ID、還沒回報的流量、目前速率
    private string? _sessionId;
    private long _hbUp, _hbDown;
    private double _lastUpBps, _lastDownBps;
    private bool _hbBusy;

    // 流量統計（只算走加速節點的連線）
    private readonly Dictionary<string, (long Up, long Down)> _lastConn = new();
    private long _totalUp, _totalDown;
    private DateTime _lastTrafficAt;
    private bool _trafficPolling;

    private static readonly Brush BarGreen = Frozen(Color.FromRgb(0x3F, 0xB9, 0x50));
    private static readonly Brush BarYellow = Frozen(Color.FromRgb(0xD2, 0x99, 0x22));
    private static readonly Brush BarRed = Frozen(Color.FromRgb(0xE5, 0x53, 0x4B));

    // 會跟我們搶虛擬網卡的程式
    private static readonly string[] ConflictProcesses =
        { "verge-mihomo", "verge-mihomo-alpha", "clash-verge", "Clash Verge", "mihomo", "clash", "FlClash", "Clash Party" };

    public MainWindow()
    {
        InitializeComponent();
        LoadLogo();
        _version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";
        VersionText.Text = "v" + _version;

        _core.Exited += OnCoreExited;
        _latencyTimer.Tick += async (_, _) => await RefreshLatencyAsync();
        _trafficTimer.Tick += async (_, _) => await RefreshTrafficAsync();
        _heartbeatTimer.Tick += async (_, _) => await SendHeartbeatAsync();
        Loaded += OnLoaded;
        Closing += OnClosing;
    }

    private static Brush Frozen(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }

    /// <summary>Assets/Dist.png 存在就用圖片，不存在就顯示文字 DIST。</summary>
    private void LoadLogo()
    {
        try
        {
            var img = new BitmapImage(new Uri("pack://application:,,,/Assets/Dist.png", UriKind.Absolute));
            HeaderLogo.Source = img;
            LoginLogo.Source = img;
            HeaderLogo.Visibility = Visibility.Visible;
            LoginLogo.Visibility = Visibility.Visible;
            HeaderLogoText.Visibility = Visibility.Collapsed;
            LoginLogoText.Visibility = Visibility.Collapsed;
            Icon = img;
        }
        catch
        {
            // 沒有放圖片就維持文字
        }
    }

    // ------------------------------------------------------------ 啟動與登入

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        var saved = TokenStore.Load();
        if (saved is null)
        {
            ShowLogin();
            return;
        }
        _token = saved.Token;
        UserText.Text = $"已登入：{saved.Username}";
        ShowMain();
        await LoadConfigAsync(showErrors: true);
    }

    private void PasswordBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) LoginButton_Click(sender, e);
    }

    private async void LoginButton_Click(object sender, RoutedEventArgs e)
    {
        var username = UsernameBox.Text.Trim();
        var password = PasswordBox.Password;
        if (username.Length == 0 || password.Length == 0)
        {
            LoginError.Text = "請輸入帳號和密碼";
            return;
        }

        LoginButton.IsEnabled = false;
        LoginError.Text = "";
        try
        {
            var result = await _api.LoginAsync(username, password);
            _token = result.Token;
            if (RememberBox.IsChecked == true) TokenStore.Save(result.Token, result.Username);
            else TokenStore.Clear();

            PasswordBox.Clear();
            UserText.Text = $"已登入：{result.Username}";
            ShowMain();
            await LoadConfigAsync(showErrors: true);
        }
        catch (ApiException ex)
        {
            LoginError.Text = ex.Message;
        }
        finally
        {
            LoginButton.IsEnabled = true;
        }
    }

    private void LogoutButton_Click(object sender, RoutedEventArgs e)
    {
        if (_core.IsRunning &&
            MessageBox.Show("登出會停止加速，確定嗎？", "DIST 加速器", MessageBoxButton.YesNo) != MessageBoxResult.Yes)
            return;
        Logout(null);
    }

    private void Logout(string? reason)
    {
        StopAcceleration();
        if (_token is not null) _ = _api.LogoutAsync(_token);
        _token = null;
        _config = null;
        TokenStore.Clear();
        ShowLogin();
        LoginError.Text = reason ?? "";
    }

    private async Task<bool> LoadConfigAsync(bool showErrors)
    {
        if (_token is null) return false;
        try
        {
            _config = await _api.GetConfigAsync(_token);
            ProcessList.ItemsSource = _config.Processes;
            UserText.Text = $"已登入：{_config.Username}";
            ErrorText.Text = "";
            return true;
        }
        catch (ApiException ex) when (ex.Status is 401 or 403)
        {
            Logout(ex.Message);
            return false;
        }
        catch (ApiException ex)
        {
            if (showErrors) ErrorText.Text = ex.Message;
            return false;
        }
    }

    // ------------------------------------------------------------ 加速開關

    private async void PowerButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (_core.IsRunning)
        {
            StopAcceleration();
            return;
        }
        await StartAccelerationAsync();
    }

    private async Task StartAccelerationAsync()
    {
        var conflict = ConflictProcesses
            .SelectMany(n => Process.GetProcessesByName(n))
            .Select(p => p.ProcessName)
            .FirstOrDefault();
        if (conflict is not null)
        {
            ErrorText.Text = $"偵測到 {conflict} 正在執行，請先完全關閉 Clash 之類的程式（包含右下角工作列）再試一次。";
            return;
        }

        _busy = true;
        PowerButton.IsEnabled = false;
        ErrorText.Text = "";
        SetStatus("連線中…", "Muted");
        try
        {
            // 每次連線都重新拿最新設定（後台改了程式清單或 IP 會立即套用）
            if (!await LoadConfigAsync(showErrors: true) || _config is null)
            {
                SetDisconnectedUi();
                return;
            }
            await _core.StartAsync(_config.Yaml);
            ResetTraffic();
            SetConnectedUi();
            _latencyTimer.Start();
            _trafficTimer.Start();

            _sessionId = Guid.NewGuid().ToString();
            _hbUp = _hbDown = 0;
            _heartbeatTimer.Interval = TimeSpan.FromSeconds(_config.HeartbeatSec >= 5 ? _config.HeartbeatSec : 10);
            _heartbeatTimer.Start();
            await SendHeartbeatAsync();
            await RefreshLatencyAsync();
        }
        catch (CoreException ex)
        {
            SetDisconnectedUi();
            ErrorText.Text = ex.Message;
        }
        finally
        {
            _busy = false;
            PowerButton.IsEnabled = true;
        }
    }

    private void StopAcceleration(bool sendFinal = true)
    {
        _latencyTimer.Stop();
        _trafficTimer.Stop();
        _heartbeatTimer.Stop();
        if (sendFinal) _ = SendFinalHeartbeat();
        else _sessionId = null;
        _core.Stop();
        SetDisconnectedUi();
    }

    private void OnCoreExited(string lastLog)
    {
        Dispatcher.Invoke(() =>
        {
            _latencyTimer.Stop();
            _trafficTimer.Stop();
            _heartbeatTimer.Stop();
            _ = SendFinalHeartbeat();
            SetDisconnectedUi();
            ErrorText.Text = "加速核心意外停止，請再按一次開始。" +
                             (string.IsNullOrWhiteSpace(lastLog) ? "" : "\n" + lastLog);
        });
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        _latencyTimer.Stop();
        _trafficTimer.Stop();
        _heartbeatTimer.Stop();
        try { SendFinalHeartbeat()?.Wait(2000); } catch { /* 關閉時不影響 */ }
        _core.Stop();
    }

    // ------------------------------------------------------------ 回報給後台

    private async Task SendHeartbeatAsync()
    {
        if (_hbBusy || _token is null || _sessionId is null) return;
        _hbBusy = true;
        long up = _hbUp, down = _hbDown;
        try
        {
            var r = await _api.HeartbeatAsync(_token, _sessionId, true, up, down, _lastUpBps, _lastDownBps, _version);
            _hbUp -= up;
            _hbDown -= down;
            if (r.Interval >= 5) _heartbeatTimer.Interval = TimeSpan.FromSeconds(r.Interval);
        }
        catch (ApiException ex) when (ex.Status is 401 or 403)
        {
            // 帳號被停用或登入過期：停止加速並回到登入畫面
            StopAcceleration(sendFinal: false);
            Logout(ex.Message);
        }
        catch
        {
            // 網路暫時不通：流量留著下次一起回報
        }
        finally
        {
            _hbBusy = false;
        }
    }

    /// <summary>告訴後台這次連線結束了（在背景送出，不卡畫面）。</summary>
    private Task? SendFinalHeartbeat()
    {
        if (_token is null || _sessionId is null) return null;
        var token = _token;
        var sid = _sessionId;
        long up = _hbUp, down = _hbDown;
        _sessionId = null;
        _hbUp = _hbDown = 0;
        return Task.Run(async () =>
        {
            try { await _api.HeartbeatAsync(token, sid, false, up, down, 0, 0, _version); }
            catch { /* 送不出去就算了，後台 35 秒沒收到也會判定離線 */ }
        });
    }

    // ------------------------------------------------------------ 延遲

    private async Task RefreshLatencyAsync()
    {
        if (!_core.IsRunning || _config is null) return;
        var delay = await _core.GetDelayAsync(_config.ProxyName);
        LatencyRow.Visibility = Visibility.Visible;

        if (delay is null)
        {
            LatencyText.Text = "逾時";
            SetBars(0, BarRed);
            return;
        }
        LatencyText.Text = $"{delay} ms";
        if (delay < 60) SetBars(3, BarGreen);
        else if (delay < 120) SetBars(2, BarYellow);
        else SetBars(1, BarRed);
    }

    private void SetBars(int lit, Brush color)
    {
        var off = (Brush)FindResource("Line");
        Bar1.Fill = lit >= 1 ? color : off;
        Bar2.Fill = lit >= 2 ? color : off;
        Bar3.Fill = lit >= 3 ? color : off;
    }

    // ------------------------------------------------------------ 流量

    private void ResetTraffic()
    {
        _lastConn.Clear();
        _totalUp = _totalDown = 0;
        _lastTrafficAt = DateTime.UtcNow;
        InRateText.Text = OutRateText.Text = "0 Kbps";
        TotalText.Text = "↓ 0 B   ↑ 0 B";
    }

    private async Task RefreshTrafficAsync()
    {
        if (_trafficPolling || !_core.IsRunning || _config is null) return;
        _trafficPolling = true;
        try
        {
            var conns = await _core.GetProxyConnectionsAsync(_config.ProxyName);
            if (conns is null) return;

            var now = DateTime.UtcNow;
            var seconds = Math.Max(0.2, (now - _lastTrafficAt).TotalSeconds);
            _lastTrafficAt = now;

            long dUp = 0, dDown = 0;
            var seen = new HashSet<string>();
            foreach (var c in conns)
            {
                seen.Add(c.Id);
                _lastConn.TryGetValue(c.Id, out var prev);
                dUp += Math.Max(0, c.Upload - prev.Up);
                dDown += Math.Max(0, c.Download - prev.Down);
                _lastConn[c.Id] = (c.Upload, c.Download);
            }
            foreach (var id in _lastConn.Keys.Where(k => !seen.Contains(k)).ToList())
                _lastConn.Remove(id);

            _totalUp += dUp;
            _totalDown += dDown;
            _hbUp += dUp;
            _hbDown += dDown;
            _lastUpBps = dUp * 8 / seconds;
            _lastDownBps = dDown * 8 / seconds;

            InRateText.Text = FormatRate(_lastDownBps);
            OutRateText.Text = FormatRate(_lastUpBps);
            TotalText.Text = $"↓ {FormatBytes(_totalDown)}   ↑ {FormatBytes(_totalUp)}";
        }
        finally
        {
            _trafficPolling = false;
        }
    }

    private static string FormatRate(double bitsPerSec)
    {
        if (bitsPerSec >= 1_000_000_000) return $"{bitsPerSec / 1_000_000_000:0.00} Gbps";
        if (bitsPerSec >= 1_000_000) return $"{bitsPerSec / 1_000_000:0.00} Mbps";
        return $"{bitsPerSec / 1_000:0.0} Kbps";
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes >= 1L << 30) return $"{bytes / (double)(1L << 30):0.00} GB";
        if (bytes >= 1L << 20) return $"{bytes / (double)(1L << 20):0.0} MB";
        if (bytes >= 1L << 10) return $"{bytes / 1024.0:0.0} KB";
        return $"{bytes} B";
    }

    // ------------------------------------------------------------ info

    private void InfoButton_Click(object sender, RoutedEventArgs e) => InfoOverlay.Visibility = Visibility.Visible;
    private void InfoClose_Click(object sender, RoutedEventArgs e) => InfoOverlay.Visibility = Visibility.Collapsed;
    private void InfoOverlay_MouseLeftButtonDown(object sender, MouseButtonEventArgs e) => InfoOverlay.Visibility = Visibility.Collapsed;
    private void InfoCard_MouseLeftButtonDown(object sender, MouseButtonEventArgs e) => e.Handled = true; // 點卡片本身不關閉

    // ------------------------------------------------------------ 畫面

    private void ShowLogin()
    {
        InfoOverlay.Visibility = Visibility.Collapsed;
        MainPanel.Visibility = Visibility.Collapsed;
        LoginPanel.Visibility = Visibility.Visible;
        UsernameBox.Focus();
    }

    private void ShowMain()
    {
        LoginPanel.Visibility = Visibility.Collapsed;
        MainPanel.Visibility = Visibility.Visible;
        SetDisconnectedUi();
    }

    private void SetStatus(string text, string brushKey)
    {
        StatusText.Text = text;
        StatusText.Foreground = (Brush)FindResource(brushKey);
    }

    private void SetConnectedUi()
    {
        SetStatus("加速中", "Green");
        PowerLabel.Text = "停止加速";
        PowerIcon.Foreground = (Brush)FindResource("Green");
        PowerButton.Background = new SolidColorBrush(Color.FromRgb(0x12, 0x33, 0x22));
    }

    private void SetDisconnectedUi()
    {
        SetStatus("未連線", "Muted");
        PowerLabel.Text = "開始加速";
        PowerIcon.Foreground = (Brush)FindResource("Muted");
        PowerButton.Background = (Brush)FindResource("Card");
        LatencyRow.Visibility = Visibility.Hidden;
        InRateText.Text = OutRateText.Text = "0 Kbps";
    }
}
