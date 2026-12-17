using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Platform;

namespace NetSteer.Service.Agent;

/// <summary>에이전트가 PC 서비스에서 쓰는 것. 서비스 본체(<see cref="ServiceLoop"/>)가 채운다.</summary>
public interface IAgentHost
{
    /// <summary>이 PC의 정책 그룹. 관리 모드가 아니면 null.</summary>
    string? Group { get; }

    /// <summary>설치한 정책 서명 공개 키에서 폐기된 것을 뺀 것.</summary>
    TrustedKeys Keys { get; }

    /// <summary>보고할 지금 상태. 원래 Wi-Fi 이름, IP, MAC, 어댑터 설명은 넣지 않는다.</summary>
    AgentSnapshot Snapshot();

    /// <summary>서버가 내려준 정책 봉투. 서비스의 정책 경로(서명·그룹·버전 확인 → 적용 → 실패 시 복원)로 넘긴다.</summary>
    void PolicyDelivered(SignedEnvelope envelope);

    Task<CommandOutcome> ReapplyAsync(CancellationToken cancellationToken);

    Task<CommandOutcome> ResetToDefaultsAsync(CancellationToken cancellationToken);

    IReadOnlyList<DiagnosticResult> Diagnose();
}

public sealed record AgentSnapshot
{
    public long PolicyVersion { get; init; }
    public string? PrimaryNetworkId { get; init; }
    public bool PrimaryManagedByVpn { get; init; }
    public IReadOnlyList<AdapterReport> Adapters { get; init; } = [];
    public IReadOnlyList<RuleReport> Rules { get; init; } = [];
    public IReadOnlyList<string> Errors { get; init; } = [];
}

public sealed record CommandOutcome(bool Succeeded, string? Detail);

/// <summary>
/// 원격 명령 실행(설계 "원격 명령"). 서명, 그룹, 이 PC가 대상인지, 기한, 이미 실행한 id인지를 확인한 뒤에만 실행한다.
/// 서버에서 왔다는 것만으로는 실행하지 않는다.
/// </summary>
public sealed class CommandRunner(IAgentHost host, ExecutedCommands executed, TimeProvider time, Action<string> log)
{
    /// <summary>실행 결과. 이미 실행한 명령이면 null(결과는 그때 이미 보냈다).</summary>
    public async Task<(CommandResult? Result, IReadOnlyList<DiagnosticResult>? Diagnostics)> RunAsync(SignedEnvelope envelope, string deviceId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        var now = time.GetUtcNow();
        if (host.Group is not { } group)
        {
            log("관리 모드가 아니어서 원격 명령을 실행하지 않습니다.");
            return (null, null);
        }

        var verified = SignatureVerifier.VerifyCommand(envelope, host.Keys, group, deviceId, now, executed.Ids(now));
        if (!verified.Ok)
        {
            log($"원격 명령을 거부했습니다: {verified.Failure}");
            return verified.Failure == VerifyFailure.Replayed || UnverifiedId(envelope) is not { } id
                ? (null, null)
                : (new CommandResult(id, false, $"명령 확인 실패: {verified.Failure}"), null);
        }

        var command = verified.Value!;
        executed.Add(command.Id, now);
        log($"원격 명령 {command.Kind}({command.Id:D})을 실행합니다.");
        switch (command.Kind)
        {
            case CommandKind.Diagnose:
                var diagnostics = host.Diagnose();
                var failed = diagnostics.Where(d => !d.Passed).Select(d => d.Check).ToList();
                return (new CommandResult(command.Id, true, failed.Count == 0 ? $"진단 {diagnostics.Count}개 모두 통과" : $"진단 실패: {string.Join(", ", failed)}"), diagnostics);
            case CommandKind.Reapply:
                return (ToResult(command.Id, await host.ReapplyAsync(cancellationToken).ConfigureAwait(false)), null);
            case CommandKind.ResetToDefaults:
                return (ToResult(command.Id, await host.ResetToDefaultsAsync(cancellationToken).ConfigureAwait(false)), null);
            default:
                return (new CommandResult(command.Id, false, $"이 PC가 모르는 명령: {command.Kind}"), null);
        }
    }

    private static CommandResult ToResult(Guid id, CommandOutcome outcome) => new(id, outcome.Succeeded, outcome.Detail);

    /// <summary>확인에 실패한 명령은 결과를 알리는 데만 id를 읽는다. 서버는 이 PC에 준 명령의 결과만 받는다.</summary>
    private static Guid? UnverifiedId(SignedEnvelope envelope)
    {
        try
        {
            using var document = JsonDocument.Parse(Convert.FromBase64String(envelope.Payload));
            return document.RootElement.TryGetProperty("id", out var id) && id.TryGetGuid(out var guid) ? guid : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException)
        {
            return null;
        }
    }
}

/// <summary>
/// PC 쪽 에이전트(설계 "회사 서버"). 등록이 안 됐으면 등록을 한 단계씩, 됐으면 1분마다 체크인한다.
/// 체크인 응답의 정책은 서비스의 정책 경로로, 명령은 <see cref="CommandRunner"/>로 보낸다.
/// 서버에 닿지 못하면 아무것도 바꾸지 않고(마지막 정책 유지), 보내지 못한 명령 결과는 다음 체크인에 보낸다.
/// </summary>
public sealed class AgentLoop
{
    public static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan MaxInterval = TimeSpan.FromHours(1);

    private readonly IAgentApi _api;
    private readonly IAgentHost _host;
    private readonly AgentFiles _files;
    private readonly TimeProvider _time;
    private readonly Action<string> _log;
    private readonly string _deviceName;
    private readonly string? _agentVersion;
    private readonly EnrollmentClient _enrollment;
    private readonly CertificateRenewer _renewer;
    private readonly CommandRunner _commands;
    private DateTimeOffset _next;
    private IReadOnlyList<DiagnosticResult> _diagnostics = [];
    private string? _lastFailure;

    public AgentLoop(IAgentApi api, IDeviceIdentity identity, IAgentHost host, AgentFiles files, TimeProvider time, Action<string> log, string deviceName, string? agentVersion = null)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        ArgumentNullException.ThrowIfNull(identity);
        _host = host ?? throw new ArgumentNullException(nameof(host));
        _files = files ?? throw new ArgumentNullException(nameof(files));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _log = log ?? throw new ArgumentNullException(nameof(log));
        _deviceName = deviceName ?? throw new ArgumentNullException(nameof(deviceName));
        _agentVersion = agentVersion;
        _enrollment = new EnrollmentClient(api, identity, files, time, log, deviceName);
        _renewer = new CertificateRenewer(api, identity, files, time, log);
        _commands = new CommandRunner(host, new ExecutedCommands(files.ExecutedPath), time, log);
    }

    public TimeSpan Interval { get; private set; } = TimeSpan.FromSeconds(CheckInResponse.DefaultCheckInSeconds);

    /// <summary>마지막 체크인이 성공했으면 그 시각.</summary>
    public DateTimeOffset? LastCheckIn { get; private set; }

    /// <summary>서비스가 자주 부른다. 때가 됐을 때만 서버에 접속한다. 서버 오류는 기록만 하고 서비스를 멈추지 않는다.</summary>
    public async Task TickAsync(CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        if (now < _next)
        {
            return;
        }

        _next = now + Interval;
        try
        {
            await RunOnceAsync(cancellationToken).ConfigureAwait(false);
            _lastFailure = null;
        }
        catch (Exception ex) when (IsServerFailure(ex, cancellationToken))
        {
            var message = ex is AgentApiException { Status: HttpStatusCode.Unauthorized }
                ? "서버가 이 PC의 장치 인증서를 받지 않습니다(폐기됐거나 서버를 새로 설치함). 마지막 정책으로 계속합니다."
                : $"서버에 닿지 못해 마지막 정책으로 계속합니다: {ex.Message}";
            if (message != _lastFailure)
            {
                _lastFailure = message;
                _log(message);
            }
        }
    }

    /// <summary>한 번: 등록 단계 또는 (갱신 →) 체크인 → 정책 전달 → 명령 실행.</summary>
    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        if (await _enrollment.StepAsync(cancellationToken).ConfigureAwait(false) is not { } certificate)
        {
            return;
        }

        try
        {
            certificate = await RenewAsync(certificate, cancellationToken).ConfigureAwait(false);
            await CheckInAsync(certificate, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            certificate.Dispose();
        }
    }

    public static bool IsServerFailure(Exception ex, CancellationToken cancellationToken) =>
        ex is AgentApiException or HttpRequestException or AuthenticationException or JsonException or CryptographicException
        || (ex is TaskCanceledException && !cancellationToken.IsCancellationRequested);

    private async Task<X509Certificate2> RenewAsync(X509Certificate2 certificate, CancellationToken cancellationToken)
    {
        try
        {
            return await _renewer.RenewIfDueAsync(certificate, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsServerFailure(ex, cancellationToken))
        {
            // 갱신은 만료까지 30일 여유가 있다. 실패해도 지금 인증서로 체크인하고 다음 번에 다시 한다.
            _log($"장치 인증서 갱신 실패, 다음 체크인 때 다시 합니다: {ex.Message}");
            return certificate;
        }
    }

    private async Task CheckInAsync(X509Certificate2 certificate, CancellationToken cancellationToken)
    {
        var state = _files.LoadState();
        var deviceId = (state.DeviceId ?? throw new InvalidOperationException("등록 상태에 장치 id가 없습니다.")).ToString("D");
        var sent = state.PendingResults;
        var response = await _api.CheckInAsync(certificate, Report(deviceId, sent), cancellationToken).ConfigureAwait(false);
        LastCheckIn = _time.GetUtcNow();
        Interval = TimeSpan.FromSeconds(Math.Clamp(response.NextCheckInSeconds, (int)MinInterval.TotalSeconds, (int)MaxInterval.TotalSeconds));
        _next = LastCheckIn.Value + Interval;
        _renewer.Retire();
        Forget(sent);

        if (response.Policy is { } policy)
        {
            _host.PolicyDelivered(policy);
        }

        foreach (var envelope in response.Commands)
        {
            var (result, diagnostics) = await _commands.RunAsync(envelope, deviceId, cancellationToken).ConfigureAwait(false);
            if (diagnostics is not null)
            {
                _diagnostics = diagnostics;
            }

            if (result is not null)
            {
                var current = _files.LoadState();
                _files.SaveState(current with { PendingResults = [.. current.PendingResults, result] });
            }
        }
    }

    private void Forget(IReadOnlyList<CommandResult> sent)
    {
        if (sent.Count == 0)
        {
            return;
        }

        var current = _files.LoadState();
        _files.SaveState(current with { PendingResults = [.. current.PendingResults.Where(r => !sent.Contains(r))] });
    }

    private StatusReport Report(string deviceId, IReadOnlyList<CommandResult> results)
    {
        var snapshot = _host.Snapshot();
        return new StatusReport
        {
            DeviceId = deviceId,
            DeviceName = _deviceName,
            WindowsVersion = Environment.OSVersion.Version.ToString(),
            AgentVersion = _agentVersion,
            PolicyVersion = snapshot.PolicyVersion,
            PrimaryNetworkId = snapshot.PrimaryNetworkId,
            PrimaryManagedByVpn = snapshot.PrimaryManagedByVpn,
            Adapters = snapshot.Adapters,
            Rules = snapshot.Rules,
            Errors = snapshot.Errors,
            Diagnostics = _diagnostics,
            CommandResults = results,
            ReportedAt = _time.GetUtcNow(),
        };
    }
}
