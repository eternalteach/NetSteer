using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using NetSteer.App.Core;
using NetSteer.Service;

namespace NetSteer.App;

/// <summary>설정 창. 화면과 연결만 하고, 판단은 MainViewModel(App.Core)에 맡긴다.</summary>
public partial class MainWindow : Window
{
    private readonly MainViewModel _main;

    public MainWindow(MainViewModel main)
    {
        _main = main ?? throw new ArgumentNullException(nameof(main));
        InitializeComponent();
        DataContext = main;
        Loaded += async (_, _) => await _main.LoadAsync(CancellationToken.None);
    }

    /// <summary>창을 닫아도 트레이는 남는다. 고친 것이 있으면 버릴지 묻는다.</summary>
    protected override void OnClosing(CancelEventArgs e)
    {
        if (_main.Draft.Dirty && MessageBox.Show(this, "적용하지 않은 변경이 있습니다. 창을 닫으면 버립니다. 닫을까요?", "NetSteer", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            e.Cancel = true;
        }

        base.OnClosing(e);
    }

    private async void OnRefresh(object sender, RoutedEventArgs e) => await _main.LoadAsync(CancellationToken.None);

    private async void OnRouteTest(object sender, RoutedEventArgs e)
    {
        int? port = int.TryParse(RoutePort.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) ? p : null;
        await _main.RouteTest.RunAsync(RouteTarget.Text.Trim(), port, CancellationToken.None);
    }

    private async void OnPreview(object sender, RoutedEventArgs e) => await _main.Preview.PreviewAsync(CancellationToken.None);

    private async void OnApply(object sender, RoutedEventArgs e)
    {
        var remote = _main.Preview.RemoteSessionChanges.Count;
        if (remote > 0 && MessageBox.Show(
                this,
                $"변경 {remote}개가 지금 원격 접속이 쓰는 경로를 바꿉니다. 연결이 끊기면 [유지]를 누를 수 없어 확인 시간이 지나면 저절로 되돌아갑니다. 적용할까요?",
                "NetSteer",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        await _main.Preview.ApplyAsync(CancellationToken.None);
    }

    private async void OnDiscard(object sender, RoutedEventArgs e) => await _main.LoadAsync(CancellationToken.None);

    private async void OnLoadHistory(object sender, RoutedEventArgs e) => await _main.Preview.LoadHistoryAsync(CancellationToken.None);

    private async void OnHistoryPreview(object sender, RoutedEventArgs e)
    {
        if (HistoryList.SelectedItem is HistoryEntry entry)
        {
            await _main.Preview.PreviewHistoryAsync(entry.Id, CancellationToken.None);
        }
    }

    private async void OnReset(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "NetSteer가 만든 경로, 메트릭, DNS 규칙, 방화벽 규칙을 모두 지우고 Windows 기본 상태로 돌립니다. 계속할까요?", "NetSteer", MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes)
        {
            await _main.Preview.ResetToDefaultsAsync(CancellationToken.None);
        }
    }

    private async void OnDiagnose(object sender, RoutedEventArgs e) => await _main.Diagnostics.RunAsync(CancellationToken.None);
}
