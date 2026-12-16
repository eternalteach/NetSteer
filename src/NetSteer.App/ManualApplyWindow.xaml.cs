using System.ComponentModel;
using System.Security.Principal;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Threading;
using NetSteer.App.Core;
using NetSteer.Platform.Windows;

namespace NetSteer.App;

/// <summary>수동 적용 모드(관리자 권한, 서비스가 없을 때만). 저널은 ProgramData\NetSteer\manual에 따로 둔다.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "엔진은 창 수명에 맞춰 OnClosed에서 정리한다.")]
public partial class ManualApplyWindow : Window
{
    private readonly ManualApplyHost? _host;
    private readonly ManualApplyViewModel? _model;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };

    public ManualApplyWindow()
    {
        InitializeComponent();
        using var me = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator))
        {
            DataContext = new { Message = "수동 적용은 관리자 권한이 필요합니다. NetSteer를 [관리자 권한으로 실행]해 다시 여세요." };
            return;
        }

        var folder = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetSteer", "manual");
        _host = new ManualApplyHost(WindowsPlatform.Create(), folder, TimeProvider.System, ServiceRunning);
        _model = new ManualApplyViewModel(_host, TimeProvider.System);
        DataContext = _model;
        _timer.Tick += async (_, _) => await _model.TickAsync(CancellationToken.None);
        _timer.Start();
    }

    protected override async void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (_model is { IsWaiting: true })
        {
            await _model.RevertAsync(CancellationToken.None);
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _timer.Stop();
        _host?.Dispose();
        base.OnClosed(e);
    }

    /// <summary>설치된 NetSteer 서비스가 돌고 있는가. 설치되지 않았으면 false.</summary>
    private static bool ServiceRunning()
    {
        try
        {
            using var service = new ServiceController("NetSteer");
            return service.Status is not ServiceControllerStatus.Stopped;
        }
        catch (InvalidOperationException)
        {
            return false; // 서비스가 설치되지 않음
        }
    }

    private void OnOpen(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Filter = "NetSteer 설정 (*.json)|*.json", Title = "적용할 설정 파일" };
        if (_model is not null && dialog.ShowDialog(this) == true)
        {
            _model.Load(dialog.FileName);
        }
    }

    private async void OnApply(object sender, RoutedEventArgs e)
    {
        if (_model is not null)
        {
            await _model.ApplyAsync(CancellationToken.None);
        }
    }

    private async void OnKeep(object sender, RoutedEventArgs e)
    {
        if (_model is not null)
        {
            await _model.KeepAsync(CancellationToken.None);
        }
    }

    private async void OnRevert(object sender, RoutedEventArgs e)
    {
        if (_model is not null)
        {
            await _model.RevertAsync(CancellationToken.None);
        }
    }
}
