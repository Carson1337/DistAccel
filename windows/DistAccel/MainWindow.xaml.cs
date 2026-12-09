using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace DistAccel;

public partial class MainWindow : Window
{
    private readonly ApiClient _api = new();
    private readonly CoreManager _core = new();
    private readonly DispatcherTimer _latencyTimer = new() { Interval = TimeSpan.FromSeconds(5) };

    private string? _token;
    private ConfigResponse? _config;
    private bool _busy;

    // 會跟我們搶虛擬網卡的程式
    private static readonly string[] ConflictProcesses =
        { "verge-mihomo", "verge-mihomo-alpha", "clash-verge", "Clash Verge", "mihomo", "clash", "FlClash", "Clash Party" };

    public MainWindow()
    {
        InitializeComponent();
        _core.Exited += OnCoreExited;
        _latencyTimer.Tick += async (_, _) => await RefreshLatencyAsync();
        Loaded += OnLoaded;
        Closing += OnClosing;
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
            ProcessesText.Text = string.Join("、", _config.Processes);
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
            SetConnectedUi();
            _latencyTimer.Start();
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

    private void StopAcceleration()
    {
        _latencyTimer.Stop();
        _core.Stop();
        SetDisconnectedUi();
    }

    private void OnCoreExited(string lastLog)
    {
        Dispatcher.Invoke(() =>
        {
            _latencyTimer.Stop();
            SetDisconnectedUi();
            ErrorText.Text = "加速核心意外停止，請再按一次開始。" +
                             (string.IsNullOrWhiteSpace(lastLog) ? "" : "\n" + lastLog);
        });
    }

    private async Task RefreshLatencyAsync()
    {
        if (!_core.IsRunning || _config is null) return;
        var delay = await _core.GetDelayAsync(_config.ProxyName);
        LatencyText.Text = delay is null ? "香港節點延遲：逾時" : $"香港節點延遲：{delay} ms";
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        _latencyTimer.Stop();
        _core.Stop();
    }

    // ------------------------------------------------------------ 畫面

    private void ShowLogin()
    {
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
        LatencyText.Text = " ";
    }
}
