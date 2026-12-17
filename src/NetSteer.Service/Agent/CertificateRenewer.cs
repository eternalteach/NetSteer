using System.Security.Cryptography.X509Certificates;
using NetSteer.Contracts.Agent;
using NetSteer.Platform;

namespace NetSteer.Service.Agent;

/// <summary>
/// 장치 인증서 갱신(만료 30일 전부터). 새 키를 만들어 새 인증서를 받고, 새 인증서로 체크인에 성공한 뒤에 이전 키와 인증서를 지운다.
/// 서버는 새 인증서가 처음 쓰일 때까지 이전 인증서도 받으므로, 도중에 꺼져도 이전 인증서로 다시 시도할 수 있다.
/// </summary>
public sealed class CertificateRenewer(IAgentApi api, IDeviceIdentity identity, AgentFiles files, TimeProvider time, Action<string> log)
{
    public static readonly TimeSpan RenewBefore = TimeSpan.FromDays(30);

    public bool IsDue(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new DateTimeOffset(certificate.NotAfter.ToUniversalTime()) - time.GetUtcNow() <= RenewBefore;
    }

    /// <summary>갱신할 때가 아니면 그대로 돌려준다.</summary>
    public async Task<X509Certificate2> RenewIfDueAsync(X509Certificate2 current, CancellationToken cancellationToken)
    {
        if (!IsDue(current))
        {
            return current;
        }

        var state = files.LoadState();
        var deviceId = state.DeviceId ?? throw new InvalidOperationException("등록 상태에 장치 id가 없습니다.");
        var keyName = state.RenewalKeyName ?? DeviceKeyNames.New();
        if (state.RenewalKeyName is null)
        {
            state = state with { RenewalKeyName = keyName };
            files.SaveState(state);
        }

        string csr;
        using (var key = identity.OpenKey(keyName) ?? identity.CreateKey(keyName))
        {
            csr = DeviceCertificates.Csr(key);
        }

        var response = await api.RenewAsync(current, new RenewRequest(csr), cancellationToken).ConfigureAwait(false);
        var renewed = DeviceCertificates.Install(identity, keyName, deviceId, response.Certificate);
        files.SaveState(state with
        {
            PreviousKeyName = state.PreviousKeyName ?? state.KeyName,
            PreviousThumbprint = state.PreviousThumbprint ?? state.CertificateThumbprint,
            KeyName = keyName,
            CertificateThumbprint = renewed.Thumbprint,
            RenewalKeyName = null,
        });
        log($"장치 인증서를 갱신했습니다. 새 인증서는 {renewed.NotAfter:yyyy-MM-dd}까지입니다.");
        current.Dispose();
        return renewed;
    }

    /// <summary>지금 인증서로 체크인에 성공한 뒤 부른다. 이전 키와 인증서를 지운다.</summary>
    public void Retire()
    {
        var state = files.LoadState();
        if (state.PreviousKeyName is null && state.PreviousThumbprint is null)
        {
            return;
        }

        if (state.PreviousThumbprint is { } thumbprint)
        {
            identity.Remove(thumbprint);
        }

        if (state.PreviousKeyName is { } keyName)
        {
            identity.DeleteKey(keyName);
        }

        files.SaveState(state with { PreviousKeyName = null, PreviousThumbprint = null });
    }
}
