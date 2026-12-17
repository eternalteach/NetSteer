using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using NetSteer.App.Core;

namespace NetSteer.App;

/// <summary>30초 확인 창. 서비스가 정한 마감까지 1초마다 세고, 마감이 지나면 닫는다(되돌리기는 서비스가 한다).</summary>
public partial class ConfirmWindow : Window
{
    private readonly ConfirmCountdown _countdown;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };

    public ConfirmWindow(ConfirmCountdown countdown)
    {
        _countdown = countdown ?? throw new ArgumentNullException(nameof(countdown));
        InitializeComponent();
        DataContext = countdown;
        _timer.Tick += (_, _) => countdown.Tick();
        countdown.PropertyChanged += OnChanged;
        _timer.Start();
    }

    protected override void OnClosed(EventArgs e)
    {
        _timer.Stop();
        _countdown.PropertyChanged -= OnChanged;
        base.OnClosed(e);
    }

    /// <summary>창을 X로 닫는 것은 [되돌리기]와 같다(마감까지 기다리지 않음).</summary>
    protected override async void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (_countdown.IsOpen)
        {
            await _countdown.RevertAsync(CancellationToken.None);
        }
    }

    private void OnChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ConfirmCountdown.IsOpen) && !_countdown.IsOpen)
        {
            Close();
        }
    }

    private async void OnKeep(object sender, RoutedEventArgs e) => await _countdown.KeepAsync(CancellationToken.None);

    private async void OnRevert(object sender, RoutedEventArgs e) => await _countdown.RevertAsync(CancellationToken.None);
}
