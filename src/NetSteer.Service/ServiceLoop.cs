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
/// 서비스 본체: 시작 때 복원 확인과 첫 적용, 이후 틱마다 확인 창 만료, 변경 알림 묶음, 정해진 간격의 정책 확인과 재적용.
/// Windows 서비스 호스트는 이것을 1초마다 부른다.
/// </summary>
public sealed class ServiceLoop : IDisposable
{
    private static readonly TimeSpan DebounceWindow = TimeSpan.FromSeconds(2);

    private readonly ServiceFiles _files;
    private readonly TimeProvider _time;
    private readonly Func<string, IPolicySource> _sourceFor;
    private readonly Action<string> _log;
    private NetSteerConfig _pc = new();
    private LocalLayer _local = new();
    private ProtectedList _installed = ProtectedList.Defaults;
    private PolicyFetcher? _fetcher;
    private DateTimeOffset _nextRefresh;

    public ServiceLoop(ServiceFiles files, PlatformServices platform, TimeProvider time, Func<string, IPolicySource> sourceFor, Action<string> log)
    {
        _files = files ?? throw new ArgumentNullException(nameof(files));
        ArgumentNullException.ThrowIfNull(platform);
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _sourceFor = sourceFor ?? throw new ArgumentNullException(nameof(sourceFor));
        _log = log ?? throw new ArgumentNullException(nameof(log));
        Settings = ServiceSettings.Compute(_pc, _local, _installed, null);
        Directory.CreateDirectory(Path.GetDirectoryName(files.JournalPath)!);
        Engine = new Engine(platform, () => Settings.Config, Journal.Open(files.JournalPath), time, () => Settings.Protected);
        Debouncer = new Debouncer(DebounceWindow, time);
    }

    public Engine Engine { get; }

    public Debouncer Debouncer { get; }

    public EffectiveSettings Settings { get; private set; }

    public void Dispose() => Engine.Dispose();

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        Reload();
        if (await Engine.RecoverAsync(cancellationToken).ConfigureAwait(false))
        {
            _log("지난번 끝나지 않은 적용을 되돌렸습니다.");
        }

        await RefreshPolicyAsync(cancellationToken).ConfigureAwait(false);
        await RunAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>설정 파일을 다시 읽는다(설정 프로그램이 저장한 뒤 부른다).</summary>
    public void Reload()
    {
        _pc = _files.LoadConfig();
        _local = _files.LoadLocal();
        _installed = _files.LoadProtected();
        _fetcher = null;
        var management = _pc.Management;
        if (management?.Mode == ManagementMode.Managed)
        {
            if (string.IsNullOrWhiteSpace(management.Group) || string.IsNullOrWhiteSpace(management.PolicyUrl))
            {
                _log("관리 모드인데 정책 그룹이나 정책 주소가 없어 정책을 받을 수 없습니다.");
            }
            else
            {
                _fetcher = new PolicyFetcher(_sourceFor(management.PolicyUrl), new PolicyStore(_files.PolicyDirectory), new TrustedKeys(_files.LoadKeys(), []), management.Group);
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
        }

        var changed = Debouncer.TryTake();
        var due = _time.GetUtcNow() >= _nextRefresh;
        if (!changed && !due)
        {
            return;
        }

        // 설계: 정책은 시작할 때, 망이 바뀔 때, 정해진 간격마다 확인한다.
        await RefreshPolicyAsync(cancellationToken).ConfigureAwait(false);
        await RunAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task RefreshPolicyAsync(CancellationToken cancellationToken)
    {
        _nextRefresh = _time.GetUtcNow() + TimeSpan.FromMinutes(Math.Max(1, _pc.Management?.RefreshMinutes ?? 15));
        if (_fetcher is null)
        {
            return;
        }

        var result = await _fetcher.FetchAsync(cancellationToken).ConfigureAwait(false);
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
}
