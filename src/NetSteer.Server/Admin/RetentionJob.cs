using Microsoft.EntityFrameworkCore;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Admin;

/// <summary>하루 한 번 보존 기간(기본 90일)이 지난 상태 기록을 지운다. 감사 기록은 지우지 않는다.</summary>
public sealed partial class RetentionJob(IServiceScopeFactory scopes, ServerOptions options, TimeProvider time, ILogger<RetentionJob> logger) : BackgroundService
{
    public static async Task<int> PurgeAsync(ServerDb db, ServerOptions options, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(options);
        var cutoff = now - TimeSpan.FromDays(options.StatusRetentionDays);
        return await db.StatusRecords.Where(r => r.ReceivedAt < cutoff).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromDays(1), time);
        do
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                var db = scope.ServiceProvider.GetRequiredService<ServerDb>();
                var removed = await PurgeAsync(db, options, time.GetUtcNow(), stoppingToken).ConfigureAwait(false);
                LogPurged(removed, options.StatusRetentionDays);
            }
            catch (Exception ex) when (ex is DbUpdateException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
            {
                LogFailed(ex);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "{Days}일 지난 상태 기록 {Count}개를 지웠습니다.")]
    private partial void LogPurged(int count, int days);

    [LoggerMessage(Level = LogLevel.Error, Message = "상태 기록 정리에 실패했습니다. 내일 다시 합니다.")]
    private partial void LogFailed(Exception ex);
}
