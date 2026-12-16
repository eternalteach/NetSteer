using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using NetSteer.App.Core;
using Forms = System.Windows.Forms;

namespace NetSteer.App;

/// <summary>
/// 알림 영역 아이콘. 3초마다 상태를 읽고, 바뀐 것만 풍선 알림으로 띄운다(TrayState가 고른다).
/// 대표망 장애 알림을 누르면 [다음 순위로 전환]을 묻는다. 적용 결과의 확인 창도 여기서 연다(창이 닫혀 있어도 뜨게).
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private readonly MainViewModel _main;
    private readonly Forms.NotifyIcon _icon = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly Forms.ToolStripMenuItem _switch;
    private readonly Forms.ToolStripMenuItem _clear;
    private readonly Forms.ToolStripMenuItem _pause;
    private readonly Forms.ToolStripMenuItem _primary;
    private TrayAction _balloonAction;
    private ConfirmWindow? _confirm;
    private bool _polling;

    public TrayIcon(MainViewModel main, Action open)
    {
        _main = main ?? throw new ArgumentNullException(nameof(main));
        ArgumentNullException.ThrowIfNull(open);
        _primary = new Forms.ToolStripMenuItem("대표망: 확인 중") { Enabled = false };
        _switch = new Forms.ToolStripMenuItem("다음 순위로 전환", null, async (_, _) => await RunAsync(TrayAction.SwitchPrimary));
        _clear = new Forms.ToolStripMenuItem("원래 순서로", null, async (_, _) => await RunAsync(TrayAction.ClearPrimaryOverride));
        _pause = new Forms.ToolStripMenuItem("일시 중지", null, async (_, _) => await _main.PauseAsync(!_main.Tray.Paused, CancellationToken.None));
        var menu = new Forms.ContextMenuStrip();
        menu.Items.AddRange([
            _primary,
            new Forms.ToolStripSeparator(),
            new Forms.ToolStripMenuItem("설정 열기", null, (_, _) => open()),
            _switch,
            _clear,
            _pause,
            new Forms.ToolStripSeparator(),
            new Forms.ToolStripMenuItem("끝내기", null, (_, _) => Application.Current.Shutdown()),
        ]);
        _icon.ContextMenuStrip = menu;
        _icon.Text = "NetSteer";
        _icon.Icon = System.Drawing.SystemIcons.Application;
        _icon.Visible = true;
        _icon.DoubleClick += (_, _) => open();
        _icon.BalloonTipClicked += async (_, _) => await OnBalloonClickedAsync(open);
        main.Countdown.PropertyChanged += OnCountdownChanged;
        _timer.Tick += async (_, _) => await PollAsync();
        _timer.Start();
    }

    public void Dispose()
    {
        _timer.Stop();
        _main.Countdown.PropertyChanged -= OnCountdownChanged;
        _icon.Visible = false;
        _icon.Dispose();
    }

    private async Task PollAsync()
    {
        if (_polling)
        {
            return; // 이전 읽기가 아직 끝나지 않았다(파이프 연결 대기 2초)
        }

        _polling = true;
        try
        {
            var notes = await _main.PollAsync(CancellationToken.None);
            var tray = _main.Tray;
            _icon.Icon = tray.Icon switch
            {
                NetSteer.App.Core.TrayIcon.Warning => System.Drawing.SystemIcons.Warning,
                NetSteer.App.Core.TrayIcon.Disconnected => System.Drawing.SystemIcons.Error,
                NetSteer.App.Core.TrayIcon.Paused => System.Drawing.SystemIcons.Information,
                _ => System.Drawing.SystemIcons.Application,
            };
            _icon.Text = tray.Tooltip.Length > 63 ? tray.Tooltip[..63] : tray.Tooltip;
            _primary.Text = tray.Tooltip;
            _clear.Visible = tray.PrimaryOverridden;
            _pause.Text = tray.Paused ? "다시 시작" : "일시 중지";
            if (notes.Count > 0)
            {
                var last = notes[^1];
                _balloonAction = last.Action;
                var text = last.Action == TrayAction.SwitchPrimary ? last.Text + " 눌러서 다음 순위 망으로 전환할 수 있습니다." : last.Text;
                _icon.ShowBalloonTip(10_000, last.Title, text, last.Action == TrayAction.None ? Forms.ToolTipIcon.Info : Forms.ToolTipIcon.Warning);
            }
        }
        finally
        {
            _polling = false;
        }
    }

    private async Task OnBalloonClickedAsync(Action open)
    {
        if (_balloonAction == TrayAction.SwitchPrimary)
        {
            if (MessageBox.Show("대표망이 응답하지 않습니다. 저장된 순서에서 다음 망을 대표망으로 임시로 쓸까요? [원래 순서로]를 누를 때까지 유지합니다.", "NetSteer", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            {
                await RunAsync(TrayAction.SwitchPrimary);
            }

            return;
        }

        open();
    }

    private async Task RunAsync(TrayAction action)
    {
        await _main.RunTrayActionAsync(action, CancellationToken.None);
        if (_main.Message is { } message)
        {
            _icon.ShowBalloonTip(5_000, "NetSteer", message, Forms.ToolTipIcon.Info);
        }
    }

    /// <summary>적용이 확인을 기다리면 확인 창을 띄우고, 끝나면 저장된 설정을 다시 읽는다.</summary>
    private async void OnCountdownChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(ConfirmCountdown.State))
        {
            return;
        }

        if (_main.Countdown.IsOpen && _confirm is null)
        {
            _confirm = new ConfirmWindow(_main.Countdown);
            _confirm.Closed += (_, _) => _confirm = null;
            _confirm.Show();
        }
        else if (!_main.Countdown.IsOpen)
        {
            if (_main.Countdown.Message is { } message)
            {
                _icon.ShowBalloonTip(5_000, "NetSteer", message, Forms.ToolTipIcon.Info);
            }

            await _main.LoadAsync(CancellationToken.None);
        }
    }
}
