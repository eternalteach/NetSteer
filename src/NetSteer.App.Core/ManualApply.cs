using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;
using NetSteer.Platform;
using NetSteer.Service;

namespace NetSteer.App.Core;

public sealed record ManualApplyResult(CycleResult? Cycle, IReadOnlyList<string> SkippedAppRules, string? Error);

/// <summary>
/// 수동 적용 모드: 서비스 없이 관리자 권한으로 같은 엔진을 이 프로세스 안에서 한 번 돌린다.
/// 앱 규칙은 서비스와 드라이버가 있어야 하므로 빼고, 사용자 적용처럼 확인 창을 거친다.
/// 서비스가 돌고 있으면 시작하지 않는다(같은 경로와 메트릭을 두고 다투지 않게). 저널은 manual 폴더에 따로 둔다.
/// </summary>
public sealed class ManualApplyHost : IDisposable
{
    private readonly PlatformServices _platform;
    private readonly string _folder;
    private readonly TimeProvider _time;
    private readonly Func<bool> _serviceRunning;
    private Engine? _engine;
    private NetSteerConfig _config = new();

    public ManualApplyHost(PlatformServices platform, string folder, TimeProvider time, Func<bool> serviceRunning)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _folder = folder ?? throw new ArgumentNullException(nameof(folder));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _serviceRunning = serviceRunning ?? throw new ArgumentNullException(nameof(serviceRunning));
    }

    public const string ServiceRunningMessage = "NetSteer 서비스가 실행 중입니다. 수동 적용은 서비스가 없을 때만 씁니다. 설정 프로그램에서 적용하세요.";

    public DateTimeOffset? ConfirmDeadline => _engine?.Status.ConfirmDeadline;

    public async Task<ManualApplyResult> ApplyAsync(NetSteerConfig config, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (_serviceRunning())
        {
            return new ManualApplyResult(null, [], ServiceRunningMessage);
        }

        var skipped = config.Rules.Where(r => r.Type == RuleType.App).Select(r => r.Name).ToList();
        _config = config with { Rules = [.. config.Rules.Where(r => r.Type != RuleType.App)] };
        if (_engine is null)
        {
            Directory.CreateDirectory(_folder);
            _engine = new Engine(_platform, () => _config, Journal.Open(Path.Combine(_folder, "journal.json")), _time, ProtectedList.Defaults);
            await _engine.RecoverAsync(cancellationToken).ConfigureAwait(false);
        }

        var cycle = await _engine.RunCycleAsync(CycleTrigger.User, cancellationToken).ConfigureAwait(false);
        return new ManualApplyResult(cycle, skipped, null);
    }

    public Task<bool> KeepAsync(Guid applyId, CancellationToken cancellationToken) =>
        _engine?.ConfirmAsync(applyId, cancellationToken) ?? Task.FromResult(false);

    public Task<bool> RevertAsync(CancellationToken cancellationToken) =>
        _engine?.RevertAsync(cancellationToken) ?? Task.FromResult(false);

    /// <summary>확인 창 타이머가 부른다. 마감이 지났으면 되돌리고 true.</summary>
    public Task<bool> ExpireAsync(CancellationToken cancellationToken) =>
        _engine?.ExpireConfirmAsync(cancellationToken) ?? Task.FromResult(false);

    public void Dispose() => _engine?.Dispose();
}
