using System.IO.Pipes;
using System.Security.Principal;
using NetSteer.Service.Pipe;

namespace NetSteer.App.Core;

/// <summary>서비스와 주고받는 통로. 화면 뒤 판단은 이것만 보고, 테스트는 가짜를 쓴다.</summary>
public interface INetSteerClient
{
    /// <summary>서비스에 닿지 못하면 ServiceUnavailableException.</summary>
    Task<PipeResponse> SendAsync(PipeRequest request, CancellationToken cancellationToken);
}

/// <summary>서비스가 꺼져 있거나 파이프가 끊겼다.</summary>
public sealed class ServiceUnavailableException : Exception
{
    public ServiceUnavailableException()
        : base(Text)
    {
    }

    public ServiceUnavailableException(string message)
        : base(message)
    {
    }

    public ServiceUnavailableException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public const string Text = "서비스에 연결할 수 없습니다. NetSteer 서비스가 실행 중인지 확인하세요.";
}

/// <summary>
/// 이름 있는 파이프 클라이언트. 요청 하나마다 연결 하나. 서비스가 파이프 토큰으로 호출자를 확인하므로
/// Identification 수준으로 연결한다(서비스는 사용자를 흉내 낼 수 없다).
/// </summary>
public sealed class PipeClient(string pipeName = PipeClient.DefaultPipeName, TimeSpan? connectTimeout = null) : INetSteerClient
{
    public const string DefaultPipeName = "NetSteer";

    private readonly TimeSpan _connectTimeout = connectTimeout ?? TimeSpan.FromSeconds(2);

    public async Task<PipeResponse> SendAsync(PipeRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var level = OperatingSystem.IsWindows() ? TokenImpersonationLevel.Identification : TokenImpersonationLevel.None;
        await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, level);
        try
        {
            await pipe.ConnectAsync(_connectTimeout, cancellationToken).ConfigureAwait(false);
            var reading = PipeProtocol.ReadAsync<PipeResponse>(pipe, cancellationToken);
            await PipeProtocol.WriteAsync(pipe, request, cancellationToken).ConfigureAwait(false);
            return await reading.ConfigureAwait(false) ?? throw new ServiceUnavailableException("서비스가 응답 없이 연결을 닫았습니다.");
        }
        catch (TimeoutException ex)
        {
            throw new ServiceUnavailableException(ServiceUnavailableException.Text, ex);
        }
        catch (IOException ex)
        {
            throw new ServiceUnavailableException(ServiceUnavailableException.Text, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new ServiceUnavailableException("서비스 파이프에 접근할 권한이 없습니다.", ex);
        }
    }
}
