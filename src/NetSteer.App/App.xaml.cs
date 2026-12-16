using System.Windows;
using System.Windows.Threading;
using NetSteer.App.Core;

namespace NetSteer.App;

/// <summary>
/// 실행 방법
/// - NetSteer.exe: 설정 창과 트레이(일반 권한). 모든 변경은 파이프로 서비스에 맡긴다.
/// - NetSteer.exe --tray: 트레이만 띄우고 창은 열지 않는다(로그인 때 자동 실행).
/// - NetSteer.exe --manual: 수동 적용 모드(관리자 권한, 서비스가 없을 때만).
/// - NetSteer.exe --policy-edit [파일]: 정책 편집 모드(관리자 PC, TPM 키로 서명).
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "트레이 아이콘은 WPF 수명에 맞춰 OnExit에서 정리한다.")]
public partial class App : Application
{
    private TrayIcon? _tray;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnUnhandled;
        var args = e.Args;
        if (args.Contains("--manual", StringComparer.OrdinalIgnoreCase))
        {
            Show(new ManualApplyWindow());
            return;
        }

        if (args.Contains("--policy-edit", StringComparer.OrdinalIgnoreCase))
        {
            var file = args.SkipWhile(a => !a.Equals("--policy-edit", StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault();
            Show(new PolicyEditWindow(file));
            return;
        }

        var main = new MainViewModel(new PipeClient(), TimeProvider.System);
        _tray = new TrayIcon(main, OpenMain);
        if (!args.Contains("--tray", StringComparer.OrdinalIgnoreCase))
        {
            OpenMain();
        }

        void OpenMain()
        {
            var window = Windows.OfType<MainWindow>().FirstOrDefault() ?? new MainWindow(main);
            window.Show();
            window.Activate();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        base.OnExit(e);
    }

    /// <summary>수동 적용과 정책 편집은 창 하나로 끝나므로 창을 닫으면 프로그램도 끝난다.</summary>
    private void Show(Window window)
    {
        window.Closed += (_, _) => Shutdown();
        window.Show();
    }

    /// <summary>처리하지 못한 오류는 감추지 않고 보여 준다. 창은 계속 쓸 수 있게 둔다.</summary>
    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(e.Exception.Message, "NetSteer 오류", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
