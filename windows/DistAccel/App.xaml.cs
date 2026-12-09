using System.Windows;

namespace DistAccel;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        // 只允許開一個
        _mutex = new Mutex(true, "DistAccel_SingleInstance", out var createdNew);
        if (!createdNew)
        {
            MessageBox.Show("DIST 加速器已經在執行中了。", "DIST 加速器", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        base.OnStartup(e);
    }

    private Mutex? _mutex;
}
