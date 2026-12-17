using System.Runtime.Versioning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NetSteer.Platform.Windows;
using NetSteer.Service.Agent;
using NetSteer.Service.Pipe;

namespace NetSteer.Service.Host;

/// <summary>Windows 서비스 본체. ServiceLoop를 1초마다 돌리고 파이프 서버를 연다. 기록은 이벤트 로그로 간다.</summary>
[SupportedOSPlatform("windows")]
internal sealed partial class ServiceWorker(ILogger<ServiceWorker> logger) : BackgroundService
{
    private static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan AgentTickInterval = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetSteer");
        var files = new ServiceFiles(root);
        var platform = WindowsPlatform.Create();
        using var notifier = new WindowsChangeNotifier();
        using var http = new HttpClient();
        var serverPolicies = new ServerPolicySource(new PolicyStore(files.PolicyDirectory));
        using var loop = new ServiceLoop(files, platform, TimeProvider.System, location => HttpsPolicySource.For(location, http), Info, serverPolicies);
        notifier.Changed += (_, _) => loop.Debouncer.Signal();

        await Guard(() => loop.StartAsync(stoppingToken)).ConfigureAwait(false);
        var dispatcher = new PipeDispatcher(loop.Engine, new Diagnostics(platform), Audit, control: loop);
        var pipes = new PipeServer(dispatcher, Error).RunAsync(stoppingToken);

        // 회사 서버(D 방식). 서버 주소는 시작할 때 읽는다. 바꾸면 서비스를 다시 시작해야 한다.
        using var server = AgentSetup.Connect(files.LoadConfig().Management, out var problem);
        if (problem is not null)
        {
            Error(problem);
        }

        var agent = server is null ? null : AgentSetup.Create(server, new WindowsDeviceIdentity(), new ServiceAgentHost(loop, serverPolicies, new Diagnostics(platform)), root, TimeProvider.System, Info);
        var agentRun = agent is null ? Task.CompletedTask : RunAgentAsync(agent, stoppingToken);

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
        await agentRun.ConfigureAwait(false);
    }

    /// <summary>에이전트는 따로 돈다. 서버가 느려도 1초 틱(확인 창 만료, 변경 감지)을 막지 않는다.</summary>
    private async Task RunAgentAsync(AgentLoop agent, CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(AgentTickInterval);
        try
        {
            do
            {
                await Guard(() => agent.TickAsync(stoppingToken)).ConfigureAwait(false);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // 서비스 중지.
        }
    }

    /// <summary>한 주기의 실패가 서비스를 멈추지 않게 하되, 반드시 이벤트 로그에 남긴다.</summary>
    private async Task Guard(Func<Task> step)
    {
        try
        {
            await step().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or System.Text.Json.JsonException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException
            or System.Security.Cryptography.CryptographicException)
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
