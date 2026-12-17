using NetSteer.Core;
using System.Text.Json;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;
using NetSteer.Platform;

namespace NetSteer.Service;

/// <summary>
/// C:\ProgramData\NetSteer 아래 파일들. config.json(PC 설정), local.json(관리 모드 로컬 층),
/// protected.json(설치 때 더한 보호 목록), keys\*.pub(정책 서명 공개 키, SPKI base64), journal\, policy\.
/// 없는 파일은 빈 값으로 본다.
/// </summary>
public sealed class ServiceFiles(string root)
{
    public string Root => root;

    public string ConfigPath => Path.Combine(root, "config.json");

    public string LocalPath => Path.Combine(root, "local.json");

    public string ProtectedPath => Path.Combine(root, "protected.json");

    public string KeysDirectory => Path.Combine(root, "keys");

    public string JournalPath => Path.Combine(root, "journal", "journal.json");

    public string PolicyDirectory => Path.Combine(root, "policy");

    public string HistoryDirectory => Path.Combine(root, "history");

    public string PendingPath => Path.Combine(root, "journal", "pending.json");

    public NetSteerConfig LoadConfig() =>
        File.Exists(ConfigPath) ? ConfigSerializer.Parse(File.ReadAllText(ConfigPath)) : new NetSteerConfig();

    public LocalLayer LoadLocal() => Read<LocalLayer>(LocalPath) ?? new LocalLayer();

    public ProtectedList LoadProtected() => ProtectedList.Defaults.Add(Read<ProtectedList>(ProtectedPath) ?? new ProtectedList());

    public IReadOnlyList<TrustedKey> LoadKeys() =>
        Directory.Exists(KeysDirectory)
            ? [.. Directory.GetFiles(KeysDirectory, "*.pub").Order(StringComparer.Ordinal).Select(f => TrustedKey.FromSpki(File.ReadAllText(f).Trim()))]
            : [];

    private static T? Read<T>(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), ConfigSerializer.Options) : default;
}

/// <summary>
/// 서비스 본체: 시작 때 복원 확인과 첫 적용, 이후 틱마다 확인 창 만료, 변경 알림 묶음, 정해진 간격의 정책 확인과 재적용,
/// 대표망 확인. 설정 프로그램의 저장·적용·이력·대표망 임시 전환도 여기서 한다.
/// Windows 서비스 호스트는 이것을 1초마다 부른다.
/// </summary>
public sealed class ServiceLoop : ISettingsControl, IDisposable
{
    private static readonly TimeSpan DebounceWindow = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan HealthInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan HealthTimeout = TimeSpan.FromSeconds(5);

    private readonly ServiceFiles _files;
    private readonly PlatformServices _platform;
    private readonly TimeProvider _time;
    private readonly Func<string, IPolicySource> _sourceFor;
    private readonly IPolicySource? _serverPolicies;
    private int _refreshRequested;
    private readonly Action<string> _log;
    private readonly SettingsHistory _history;
    private readonly SemaphoreSlim _control = new(1, 1);
    private NetSteerConfig _pc = new();
    private LocalLayer _local = new();
    private ProtectedList _installed = ProtectedList.Defaults;
    private PolicyFetcher? _fetcher;
    private DateTimeOffset _nextRefresh;
    private DateTimeOffset _nextHealth;
    private HashSet<string> _skipped = new(StringComparer.Ordinal);
    private PendingChange? _pending;
    private DateTimeOffset? _policyCheckedAt;
    private string? _policyResult;

    /// <param name="serverPolicies">회사 서버(D 방식)에서 받은 정책을 내주는 곳. 설정에 서버 주소가 있으면 정책 주소 대신 쓴다.</param>
    public ServiceLoop(ServiceFiles files, PlatformServices platform, TimeProvider time, Func<string, IPolicySource> sourceFor, Action<string> log, IPolicySource? serverPolicies = null)
    {
        _serverPolicies = serverPolicies;
        _files = files ?? throw new ArgumentNullException(nameof(files));
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _sourceFor = sourceFor ?? throw new ArgumentNullException(nameof(sourceFor));
        _log = log ?? throw new ArgumentNullException(nameof(log));
        _history = new SettingsHistory(files.HistoryDirectory);
        Settings = ServiceSettings.Compute(_pc, _local, _installed, null);
        Directory.CreateDirectory(Path.GetDirectoryName(files.JournalPath)!);
        Engine = new Engine(platform, () => WithOverride(Settings.Config), Journal.Open(files.JournalPath), time, () => Settings.Protected);
        Debouncer = new Debouncer(DebounceWindow, time);
    }

    public Engine Engine { get; }

    public Debouncer Debouncer { get; }

    public EffectiveSettings Settings { get; private set; }

    public SavedSettings Saved => new(_pc, _local, _pc.Management?.Mode == ManagementMode.Managed ? _fetcher?.Current?.Locks : null);

    /// <summary>설치한 정책 서명 공개 키에서 정책이 폐기한 키를 뺀 것. 원격 명령 확인에 쓴다.</summary>
    public TrustedKeys PolicyKeys => new TrustedKeys(_files.LoadKeys(), []).WithRevoked(new PolicyStore(_files.PolicyDirectory).LoadRevoked());

    /// <summary>다음 틱에서 정책을 바로 확인하고 다시 적용한다(서버가 새 정책을 내려줬을 때). 다른 스레드에서 불러도 된다.</summary>
    public void RequestPolicyRefresh() => Interlocked.Exchange(ref _refreshRequested, 1);

    /// <summary>원격 명령 "다시 적용". 자동 주기와 같이 확인 창 없이 확정한다.</summary>
    public async Task<CycleResult> ReapplyAsync(CancellationToken cancellationToken)
    {
        using (Debouncer.BeginApply())
        {
            return await Engine.RunCycleAsync(CycleTrigger.Automatic, cancellationToken).ConfigureAwait(false);
        }
    }

    public PrimaryHealthState Health { get; private set; } = PrimaryHealthState.Unknown;

    /// <summary>[다음 순위로 전환]으로 건너뛰는 대표망. 저장된 순서는 그대로다.</summary>
    public IReadOnlyList<string> SkippedPrimaries => [.. _skipped.Order(StringComparer.Ordinal)];

    public PolicyState? Policy =>
        _pc.Management is { Mode: ManagementMode.Managed, Group: { } group }
            ? new PolicyState(group, _fetcher?.Current?.Version, _policyCheckedAt, _policyResult)
            : null;

    public void Dispose()
    {
        Engine.Dispose();
        _control.Dispose();
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        RestoreInterruptedChange();
        Reload();
        if (await Engine.RecoverAsync(cancellationToken).ConfigureAwait(false))
        {
            _log("지난번 끝나지 않은 적용을 되돌렸습니다.");
        }

        await RefreshPolicyAsync(cancellationToken).ConfigureAwait(false);
        await RunAsync(cancellationToken).ConfigureAwait(false);
        _nextHealth = _time.GetUtcNow() + HealthInterval;
    }

    /// <summary>설정 파일을 다시 읽는다.</summary>
    public void Reload()
    {
        _pc = _files.LoadConfig();
        _local = _files.LoadLocal();
        _installed = _files.LoadProtected();
        _fetcher = null;
        var management = _pc.Management;
        if (management?.Mode == ManagementMode.Managed)
        {
            var source = !string.IsNullOrWhiteSpace(management.ServerUrl) && _serverPolicies is not null
                ? _serverPolicies
                : string.IsNullOrWhiteSpace(management.PolicyUrl) ? null : _sourceFor(management.PolicyUrl);
            if (string.IsNullOrWhiteSpace(management.Group) || source is null)
            {
                _log("관리 모드인데 정책 그룹이나 정책 주소(서버 주소)가 없어 정책을 받을 수 없습니다.");
            }
            else
            {
                _fetcher = new PolicyFetcher(source, new PolicyStore(_files.PolicyDirectory), new TrustedKeys(_files.LoadKeys(), []), management.Group);
                _fetcher.LoadStored();
            }
        }

        Recompute();
    }

    public async Task TickAsync(CancellationToken cancellationToken)
    {
        if (await Engine.ExpireConfirmAsync(cancellationToken).ConfigureAwait(false))
        {
            _log("확인 시간 안에 유지를 누르지 않아 이전 상태로 되돌렸습니다.");
            await WithControlAsync(() => RestorePending("확인 시간이 지남"), cancellationToken).ConfigureAwait(false);
        }

        var now = _time.GetUtcNow();
        if (now >= _nextHealth)
        {
            _nextHealth = now + HealthInterval;
            await CheckPrimaryAsync(cancellationToken).ConfigureAwait(false);
        }

        var changed = Debouncer.TryTake();
        var due = now >= _nextRefresh | Interlocked.Exchange(ref _refreshRequested, 0) == 1;
        if (!changed && !due)
        {
            return;
        }

        // 설계: 정책은 시작할 때, 망이 바뀔 때, 정해진 간격마다 확인한다.
        await RefreshPolicyAsync(cancellationToken).ConfigureAwait(false);
        await RunAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<CandidatePreview> PreviewCandidateAsync(SettingsCandidate candidate, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        var (effective, errors) = Evaluate(candidate);
        if (effective is null)
        {
            return new CandidatePreview(null, errors);
        }

        var preview = await Engine.PreviewAsync(WithOverride(effective.Config), effective.Protected, cancellationToken).ConfigureAwait(false);
        return new CandidatePreview(preview, [.. errors, .. preview.Plan.Refusals]);
    }

    public Task<SettingsApplyResult> ApplyCandidateAsync(SettingsCandidate candidate, string user, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(user);
        return WithControlAsync(async () =>
        {
            if (_pending is not null || Engine.Status.State == JournalState.AwaitingConfirm)
            {
                return new SettingsApplyResult(null, [Issue.Error(IssueCode.InvalidValue, "설정", "확인을 기다리는 적용이 있습니다. [유지]나 [되돌리기] 뒤에 다시 저장하세요.")]);
            }

            var (effective, errors) = Evaluate(candidate);
            if (effective is null)
            {
                return new SettingsApplyResult(null, errors);
            }

            var preview = await Engine.PreviewAsync(WithOverride(effective.Config), effective.Protected, cancellationToken).ConfigureAwait(false);
            if (preview.Plan.Refusals.Count > 0)
            {
                return new SettingsApplyResult(null, preview.Plan.Refusals);
            }

            var now = _time.GetUtcNow();
            var record = new HistoryRecord(SettingsHistory.NewId(now), now, user, Summarize(candidate), candidate.Config, candidate.Local);
            Begin(new PendingChange
            {
                FilesChanged = true,
                PreviousConfig = AtomicFile.ReadOrNull(_files.ConfigPath),
                PreviousLocal = AtomicFile.ReadOrNull(_files.LocalPath),
                PreviousSkipped = SkippedPrimaries,
                Record = record,
            });
            if (candidate.Config is { } config)
            {
                AtomicFile.Write(_files.ConfigPath, ConfigSerializer.Serialize(config));
            }

            if (candidate.Local is { } local)
            {
                AtomicFile.Write(_files.LocalPath, JsonSerializer.Serialize(local, ConfigSerializer.Options));
            }

            Reload();
            return new SettingsApplyResult(await RunUserCycleAsync(cancellationToken).ConfigureAwait(false), []);
        }, cancellationToken);
    }

    public async Task<bool> KeepAsync(Guid applyId, CancellationToken cancellationToken)
    {
        if (!await Engine.ConfirmAsync(applyId, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        await WithControlAsync(FinishPending, cancellationToken).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> RevertAsync(CancellationToken cancellationToken)
    {
        if (!await Engine.RevertAsync(cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        await WithControlAsync(() => RestorePending("사용자가 되돌림"), cancellationToken).ConfigureAwait(false);
        return true;
    }

    public IReadOnlyList<HistoryEntry> History() => _history.List();

    public HistoryRecord? ReadHistory(string id) => _history.Read(id);

    public Task<ControlResult> SwitchPrimaryAsync(CancellationToken cancellationToken) =>
        WithControlAsync(async () =>
        {
            if (Busy() is { } busy)
            {
                return new ControlResult(null, busy);
            }

            var current = Engine.LastResult?.Plan?.PrimaryNetworkId;
            if (current is null)
            {
                return new ControlResult(null, "지금 대표망이 없어 다음 순위로 바꿀 수 없습니다.");
            }

            var next = new HashSet<string>(_skipped, StringComparer.Ordinal) { current };
            var preview = await Engine.PreviewAsync(WithOverride(Settings.Config, next), Settings.Protected, cancellationToken).ConfigureAwait(false);
            if (preview.Plan.PrimaryNetworkId is null || preview.Plan.PrimaryNetworkId == current)
            {
                return new ControlResult(null, "대표망 순서에서 다음으로 연결된 망이 없습니다.");
            }

            return await ChangeSkippedAsync(next, cancellationToken).ConfigureAwait(false);
        }, cancellationToken);

    public Task<ControlResult> ClearPrimaryOverrideAsync(CancellationToken cancellationToken) =>
        WithControlAsync(async () =>
        {
            if (Busy() is { } busy)
            {
                return new ControlResult(null, busy);
            }

            return _skipped.Count == 0
                ? new ControlResult(null, "임시로 바꾼 대표망이 없습니다.")
                : await ChangeSkippedAsync(new HashSet<string>(StringComparer.Ordinal), cancellationToken).ConfigureAwait(false);
        }, cancellationToken);

    private async Task<ControlResult> ChangeSkippedAsync(HashSet<string> next, CancellationToken cancellationToken)
    {
        Begin(new PendingChange { PreviousSkipped = SkippedPrimaries });
        _skipped = next;
        return new ControlResult(await RunUserCycleAsync(cancellationToken).ConfigureAwait(false), null);
    }

    private string? Busy() =>
        _pending is not null || Engine.Status.State == JournalState.AwaitingConfirm
            ? "확인을 기다리는 적용이 있습니다. [유지]나 [되돌리기] 뒤에 다시 하세요."
            : Engine.Status.Paused ? "일시 중지 중입니다." : null;

    /// <summary>사용자 적용 한 번. 확인을 기다리면 보류를 남기고, 바로 끝났으면 확정, 실패면 이전 설정으로 되돌린다.</summary>
    private async Task<CycleResult> RunUserCycleAsync(CancellationToken cancellationToken)
    {
        CycleResult result;
        using (Debouncer.BeginApply())
        {
            result = await Engine.RunCycleAsync(CycleTrigger.User, cancellationToken).ConfigureAwait(false);
        }

        switch (result.Outcome)
        {
            case CycleOutcome.AwaitingConfirm:
                _pending = _pending! with { ApplyId = result.ApplyId };
                AtomicFile.Write(_files.PendingPath, JsonSerializer.Serialize(_pending, ConfigSerializer.Options));
                break;
            case CycleOutcome.NoChange or CycleOutcome.Committed or CycleOutcome.Paused:
                FinishPending(); // 일시 중지 중 저장은 재개할 때 적용된다
                break;
            default:
                RestorePending(result.Reason ?? result.Outcome.ToString());
                break;
        }

        return result;
    }

    private void Begin(PendingChange change)
    {
        _pending = change;
        AtomicFile.Write(_files.PendingPath, JsonSerializer.Serialize(change, ConfigSerializer.Options));
    }

    private void FinishPending()
    {
        if (_pending?.Record is { } record)
        {
            _history.Add(record);
        }

        _pending = null;
        File.Delete(_files.PendingPath);
    }

    private void RestorePending(string reason)
    {
        if (_pending is not { } pending)
        {
            return;
        }

        if (pending.FilesChanged)
        {
            AtomicFile.Restore(_files.ConfigPath, pending.PreviousConfig);
            AtomicFile.Restore(_files.LocalPath, pending.PreviousLocal);
            Reload();
            _log($"설정을 이전 내용으로 되돌렸습니다({reason}).");
        }

        _skipped = new HashSet<string>(pending.PreviousSkipped, StringComparer.Ordinal);
        _pending = null;
        File.Delete(_files.PendingPath);
    }

    /// <summary>확인을 기다리다 서비스가 꺼졌으면 설정 파일을 이전 것으로 돌린다(망 상태는 Engine.RecoverAsync가 돌린다).</summary>
    private void RestoreInterruptedChange()
    {
        var json = AtomicFile.ReadOrNull(_files.PendingPath);
        if (json is null)
        {
            return;
        }

        try
        {
            var pending = JsonSerializer.Deserialize<PendingChange>(json, ConfigSerializer.Options);
            if (pending is { FilesChanged: true })
            {
                AtomicFile.Restore(_files.ConfigPath, pending.PreviousConfig);
                AtomicFile.Restore(_files.LocalPath, pending.PreviousLocal);
                _log("확인을 기다리던 설정 변경을 되돌렸습니다(서비스가 다시 시작됨).");
            }
        }
        catch (JsonException ex)
        {
            _log($"보류 중이던 설정 변경 기록을 읽지 못해 지웁니다: {ex.Message}");
        }

        File.Delete(_files.PendingPath);
    }

    /// <summary>새 설정을 검사하고, 통과하면 그 설정으로 서비스가 쓸 합친 설정을 만든다.</summary>
    private (EffectiveSettings? Effective, IReadOnlyList<Issue> Errors) Evaluate(SettingsCandidate candidate)
    {
        var errors = new List<Issue>();
        var managed = _pc.Management?.Mode == ManagementMode.Managed;
        var pc = _pc;
        var local = _local;
        if (!managed)
        {
            if (candidate.Config is null || candidate.Local is not null)
            {
                errors.Add(Issue.Error(IssueCode.InvalidValue, "설정", "단독 모드에서는 PC 설정 전체를 보내야 합니다."));
                return (null, errors);
            }

            pc = candidate.Config;
        }
        else
        {
            var policy = _fetcher?.Current;
            if (candidate.Config is { } config)
            {
                var unmanage = config.Management?.Mode is not ManagementMode.Managed && policy?.Locks.AllowUnmanage == true;
                if (!unmanage || candidate.Local is not null)
                {
                    errors.Add(Issue.Error(IssueCode.ManagedSettingsLocked, "설정", "관리 모드에서는 로컬 규칙만 저장할 수 있습니다. 관리 해제는 정책이 허용할 때만 됩니다."));
                    return (null, errors);
                }

                pc = config;
            }
            else if (candidate.Local is { } layer)
            {
                if (layer.Rules.Count > 0 && policy?.Locks.AllowLocalRules != true)
                {
                    errors.Add(Issue.Error(IssueCode.LocalRulesNotAllowed, "로컬 규칙", "회사 정책이 이 PC의 규칙 추가를 허용하지 않습니다."));
                }

                foreach (var rule in layer.Rules.Where(r => Settings.LockedRules.Contains(r.Name)))
                {
                    errors.Add(Issue.Error(IssueCode.PolicyRuleLocked, rule.Name, "정책에서 온 규칙과 이름이 같아 저장할 수 없습니다."));
                }

                local = layer;
            }
            else
            {
                errors.Add(Issue.Error(IssueCode.InvalidValue, "설정", "저장할 내용이 없습니다."));
            }
        }

        if (errors.Count > 0)
        {
            return (null, errors);
        }

        var effective = ServiceSettings.Compute(pc, local, _installed, _fetcher?.Current);
        errors.AddRange(ConfigValidator.Validate(effective.Config).Where(i => i.Severity == IssueSeverity.Error));
        return errors.Count > 0 ? (null, errors) : (effective, errors);
    }

    private static string Summarize(SettingsCandidate candidate) =>
        candidate.Config is { } config
            ? $"네트워크 {config.Networks.Count}개, 규칙 {config.Rules.Count}개"
            : $"로컬 규칙 {candidate.Local?.Rules.Count ?? 0}개";

    private NetSteerConfig WithOverride(NetSteerConfig config) => WithOverride(config, _skipped);

    private static NetSteerConfig WithOverride(NetSteerConfig config, HashSet<string> skipped) =>
        skipped.Count == 0
            ? config
            : config with { Primary = config.Primary with { Order = [.. config.Primary.Order.Where(id => !skipped.Contains(id))] } };

    /// <summary>
    /// 대표망 확인 주소로 연결해 보고, failures회 연속 실패하면 장애로 알린다. 대표망이 없으면 실패로 센다.
    /// 대표망을 스스로 바꾸지는 않는다(설계 "장애 시 알림만").
    /// </summary>
    private async Task CheckPrimaryAsync(CancellationToken cancellationToken)
    {
        var config = Settings.Config;
        var status = Engine.Status;
        if (status.Paused || status.State == JournalState.AwaitingConfirm || config.Primary.Order.Count == 0
            || !Uri.TryCreate(config.Primary.Probe, UriKind.Absolute, out var target))
        {
            Health = PrimaryHealthState.Unknown;
            return;
        }

        var primary = Engine.LastResult?.Plan?.PrimaryNetworkId;
        var failures = Health.NetworkId == primary ? Health.ConsecutiveFailures : 0;
        var ok = primary is not null && await _platform.Probe.TryConnectAsync(target, HealthTimeout, cancellationToken).ConfigureAwait(false);
        failures = ok ? 0 : failures + 1;
        var failing = failures >= Math.Max(1, config.Primary.Failures);
        if (failing && !Health.Failing)
        {
            _log(primary is null ? "대표망으로 쓸 망이 연결돼 있지 않습니다." : $"대표망 {primary}의 인터넷 확인이 {failures}회 연속 실패했습니다.");
        }

        Health = new PrimaryHealthState(primary, failures, failing, _time.GetUtcNow());
    }

    private async Task RefreshPolicyAsync(CancellationToken cancellationToken)
    {
        _nextRefresh = _time.GetUtcNow() + TimeSpan.FromMinutes(Math.Max(1, _pc.Management?.RefreshMinutes ?? 15));
        if (_fetcher is null)
        {
            return;
        }

        var result = await _fetcher.FetchAsync(cancellationToken).ConfigureAwait(false);
        _policyCheckedAt = _time.GetUtcNow();
        _policyResult = result.Outcome == PolicyFetchOutcome.Kept ? result.Reason : result.Outcome.ToString();
        switch (result.Outcome)
        {
            case PolicyFetchOutcome.Updated:
                _log($"정책 {result.Policy!.Group} 버전 {result.Policy.Version}을 받았습니다.");
                Recompute();
                break;
            case PolicyFetchOutcome.Kept:
                _log($"{result.Reason} 마지막 정책을 유지합니다.");
                break;
        }
    }

    private void Recompute()
    {
        Settings = ServiceSettings.Compute(_pc, _local, _installed, _fetcher?.Current);
        foreach (var warning in Settings.Warnings)
        {
            _log($"{warning.Subject}: {warning.Message}");
        }
    }

    private async Task RunAsync(CancellationToken cancellationToken)
    {
        using (Debouncer.BeginApply())
        {
            var result = await Engine.RunCycleAsync(CycleTrigger.Automatic, cancellationToken).ConfigureAwait(false);
            if (result.Outcome is CycleOutcome.RolledBack or CycleOutcome.Refused)
            {
                _log($"적용 결과 {result.Outcome}: {result.Reason}");
            }
        }
    }

    private async Task<T> WithControlAsync<T>(Func<Task<T>> action, CancellationToken cancellationToken)
    {
        await _control.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await action().ConfigureAwait(false);
        }
        finally
        {
            _control.Release();
        }
    }

    private Task<bool> WithControlAsync(Action action, CancellationToken cancellationToken) =>
        WithControlAsync(() =>
        {
            action();
            return Task.FromResult(true);
        }, cancellationToken);
}
