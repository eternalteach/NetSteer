using System.Runtime.Versioning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NetSteer.Platform.Windows;
using NetSteer.Service.Pipe;

namespace NetSteer.Service.Host;

/// <summary>Windows 서비스 본체. ServiceLoop를 1초마다 돌리고 파이프 서버를 연다. 기록은 이벤트 로그로 간다.</summary>
[SupportedOSPlatform("windows")]
internal sealed partial class ServiceWorker(ILogger<ServiceWorker> logger) : BackgroundService
{
    private static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetSteer");
        var files = new ServiceFiles(root);
        var platform = WindowsPlatform.Create();
        using var notifier = new WindowsChangeNotifier();
        using var http = new HttpClient();
        using var loop = new ServiceLoop(files, platform, TimeProvider.System, location => HttpsPolicySource.For(location, http), Info);
        notifier.Changed += (_, _) => loop.Debouncer.Signal();

        await Guard(() => loop.StartAsync(stoppingToken)).ConfigureAwait(false);
        var dispatcher = new PipeDispatcher(loop.Engine, new Diagnostics(platform), Audit, () => loop.Settings);
        var pipes = new PipeServer(dispatcher, Error).RunAsync(stoppingToken);

        using var timer = new PeriodicTimer(TickInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await Guard(() => loop.TickAsync(stoppingToken)).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // 서비스 중지.
        }

        await pipes.ConfigureAwait(false);
    }

    /// <summary>한 주기의 실패가 서비스를 멈추지 않게 하되, 반드시 이벤트 로그에 남긴다.</summary>
    private async Task Guard(Func<Task> step)
    {
        try
        {
            await step().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or System.Text.Json.JsonException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException)
        {
            Error($"주기 실패: {ex}");
        }
    }

    private void Info(string message) => LogInfo(logger, message);

    private void Audit(string message) => LogAudit(logger, message);

    private void Error(string message) => LogError(logger, message);

    [LoggerMessage(EventId = 1000, Level = LogLevel.Information, Message = "{Message}")]
    private static partial void LogInfo(ILogger logger, string message);

    [LoggerMessage(EventId = 2000, Level = LogLevel.Warning, Message = "권한 확인: {Message}")]
    private static partial void LogAudit(ILogger logger, string message);

    [LoggerMessage(EventId = 3000, Level = LogLevel.Error, Message = "{Message}")]
    private static partial void LogError(ILogger logger, string message);
}
