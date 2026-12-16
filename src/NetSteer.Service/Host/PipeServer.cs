using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using NetSteer.Core.Configuration;
using NetSteer.Service.Pipe;

namespace NetSteer.Service.Host;

/// <summary>
/// 이름 있는 파이프 \\.\pipe\NetSteer. 서비스가 먼저 만들어(FirstPipeInstance) 가로채기를 막고,
/// 호출자는 파이프 토큰으로 직접 확인한다. 상승된 관리자 토큰 또는 "NetSteer Operators" 로컬 그룹만 바꿀 수 있다.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class PipeServer(PipeDispatcher dispatcher, Action<string> error, string pipeName = PipeServer.PipeName)
{
    public const string PipeName = "NetSteer";
    public const string OperatorsGroup = "NetSteer Operators";
    private const int MaxInstances = 4;

    // 0이면 Windows는 상대가 읽을 때까지 쓰기를 붙잡는다. 한 메시지가 들어갈 만큼 잡는다.
    internal const int BufferBytes = 64 * 1024;

    public Task RunAsync(CancellationToken cancellationToken) =>
        Task.WhenAll(Enumerable.Range(0, MaxInstances).Select(i => ServeAsync(first: i == 0, cancellationToken)));

    private async Task ServeAsync(bool first, CancellationToken cancellationToken)
    {
        if (!first)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(200), cancellationToken).ConfigureAwait(false); // 첫 인스턴스가 먼저 만들어지게
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return; // 시작하자마자 멈추라는 요청: 정상 종료
            }
        }

        var creatorFirst = first;
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                using var pipe = Create(pipeName, creatorFirst);
                creatorFirst = false;
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                await HandleAsync(pipe, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // 한 요청의 실패로 파이프 인스턴스가 멈추지 않게 하되, 반드시 기록한다.
                error($"파이프 처리 실패: {ex}");
            }
        }
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        var json = await PipeProtocol.ReadRawAsync(pipe, cancellationToken).ConfigureAwait(false);
        if (json is null)
        {
            error("파이프: 요청 없이 연결이 닫힘");
            return;
        }

        PipeResponse response;
        try
        {
            var caller = Identify(pipe);
            response = await dispatcher.HandleRawAsync(json, caller, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // 연결을 그냥 끊지 않고 실패 응답을 보낸다. 원인은 기록에 남긴다.
            error($"파이프 요청 처리 실패: {ex}");
            response = PipeResponse.Fail("서비스가 요청을 처리하지 못했습니다. 이벤트 로그를 확인하세요.");
        }

        await PipeProtocol.WriteAsync(pipe, response, cancellationToken).ConfigureAwait(false);
        pipe.WaitForPipeDrain(); // 상대가 응답을 다 읽기 전에 닫으면 Windows가 남은 데이터를 버린다.
    }

    private static CallerIdentity Identify(NamedPipeServerStream pipe)
    {
        // 그룹 이름 조회(LSA)는 호출자 토큰으로 가장한 상태에서는 거부되므로 먼저 서비스 권한으로 한다.
        var operators = OperatorsSid();
        CallerIdentity? caller = null;
        pipe.RunAsClient(() =>
        {
            using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
            var principal = new WindowsPrincipal(identity);
            caller = new CallerIdentity(
                identity.Name,
                IsElevatedAdmin: principal.IsInRole(WindowsBuiltInRole.Administrator),
                IsOperator: operators is not null && principal.IsInRole(operators));
        });
        return caller ?? throw new UnauthorizedAccessException("파이프 호출자를 확인하지 못함");
    }

    private static SecurityIdentifier? OperatorsSid()
    {
        try
        {
            return (SecurityIdentifier)new NTAccount(OperatorsGroup).Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException)
        {
            return null; // 운영자 그룹이 아직 없음(설치 단계에서 만든다).
        }
    }

    private static NamedPipeServerStream Create(string name, bool first)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        var options = PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, MaxInstances, PipeTransmissionMode.Byte, options, BufferBytes, BufferBytes, security);
    }
}
