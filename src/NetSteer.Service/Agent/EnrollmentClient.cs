using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using NetSteer.Contracts.Agent;
using NetSteer.Platform;

namespace NetSteer.Service.Agent;

/// <summary>
/// 등록(설계 "PC 등록과 인증"): 설치 때 넣은 토큰과 이 PC가 만든 키로 등록을 요청하고, 관리자가 승인할 때까지
/// 같은 키로 서명한 확인을 보내며 기다린 뒤 장치 인증서를 저장한다. 한 번 부를 때 한 단계만 한다.
/// </summary>
public sealed class EnrollmentClient(IAgentApi api, IDeviceIdentity identity, AgentFiles files, TimeProvider time, Action<string> log, string deviceName)
{
    private string? _lastNote;

    /// <summary>등록이 끝났으면 장치 인증서, 아직이면 null.</summary>
    public async Task<X509Certificate2?> StepAsync(CancellationToken cancellationToken)
    {
        var state = files.LoadState();
        if (state.CertificateThumbprint is { } thumbprint)
        {
            if (identity.Find(thumbprint) is { } certificate)
            {
                return certificate;
            }

            Note("저장한 장치 인증서가 없어져 등록을 처음부터 다시 해야 합니다. 새 등록 토큰이 필요합니다.");
            files.SaveState(new AgentState { PendingResults = state.PendingResults });
            return null;
        }

        return state.DeviceId is { } deviceId
            ? await WaitForApprovalAsync(state, deviceId, cancellationToken).ConfigureAwait(false)
            : await RequestAsync(state, cancellationToken).ConfigureAwait(false);
    }

    private async Task<X509Certificate2?> RequestAsync(AgentState state, CancellationToken cancellationToken)
    {
        var token = files.ReadToken();
        if (token is null)
        {
            Note("등록 토큰이 없어 서버에 등록하지 않았습니다.");
            return null;
        }

        var tokenHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
        if (state.RefusedTokenHash == tokenHash)
        {
            return null;
        }

        var keyName = state.KeyName ?? DeviceKeyNames.New();
        if (state.KeyName is null)
        {
            state = state with { KeyName = keyName };
            files.SaveState(state);
        }

        string csr;
        using (var key = identity.OpenKey(keyName) ?? identity.CreateKey(keyName))
        {
            csr = DeviceCertificates.Csr(key);
        }

        EnrollResponse response;
        try
        {
            response = await api.EnrollAsync(new EnrollRequest(token, deviceName, csr), cancellationToken).ConfigureAwait(false);
        }
        catch (AgentApiException ex) when (ex.Status == HttpStatusCode.BadRequest)
        {
            files.SaveState(state with { RefusedTokenHash = tokenHash });
            Note($"등록 요청이 거절됐습니다. 새 토큰을 넣어야 합니다. {ex.Message}");
            return null;
        }

        files.SaveState(state with { DeviceId = response.DeviceId, RefusedTokenHash = null });
        files.DeleteToken();
        Note($"등록을 요청했습니다(장치 {response.DeviceId:D}). 관리자 승인을 기다립니다.");
        return null;
    }

    private async Task<X509Certificate2?> WaitForApprovalAsync(AgentState state, Guid deviceId, CancellationToken cancellationToken)
    {
        var keyName = state.KeyName ?? throw new InvalidOperationException("등록 상태에 장치 키 이름이 없습니다.");
        var now = time.GetUtcNow();
        string signature;
        using (var key = identity.OpenKey(keyName))
        {
            if (key is null)
            {
                Note("등록 중이던 장치 키가 없어졌습니다. 새 등록 토큰으로 다시 등록해야 합니다.");
                files.SaveState(new AgentState { PendingResults = state.PendingResults });
                return null;
            }

            signature = Convert.ToBase64String(key.SignData(EnrollmentProof.Bytes(deviceId, now), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }

        EnrollStatusResponse response;
        try
        {
            response = await api.EnrollStatusAsync(new EnrollStatusRequest(deviceId, now, signature), cancellationToken).ConfigureAwait(false);
        }
        catch (AgentApiException ex) when (ex.Status == HttpStatusCode.NotFound)
        {
            Note("서버가 이 PC의 등록 요청을 찾지 못했습니다. PC 시계가 맞는지 확인하세요.");
            return null;
        }

        switch (response.State)
        {
            case EnrollState.Approved:
                var certificate = DeviceCertificates.Install(identity, keyName, deviceId, response.Certificate
                    ?? throw new CryptographicException("승인 응답에 장치 인증서가 없습니다."));
                files.SaveState(state with { CertificateThumbprint = certificate.Thumbprint });
                Note($"관리자가 승인했습니다. 장치 인증서는 {certificate.NotAfter:yyyy-MM-dd}까지입니다.");
                return certificate;
            case EnrollState.Rejected or EnrollState.Revoked:
                identity.DeleteKey(keyName);
                files.SaveState(new AgentState { PendingResults = state.PendingResults });
                Note(response.State == EnrollState.Rejected ? "관리자가 등록을 거절했습니다." : "관리자가 이 PC를 폐기했습니다.");
                return null;
            default:
                Note("관리자 승인을 기다리는 중입니다.");
                return null;
        }
    }

    /// <summary>같은 상황을 1분마다 되풀이해 기록하지 않는다.</summary>
    private void Note(string message)
    {
        if (message != _lastNote)
        {
            _lastNote = message;
            log(message);
        }
    }
}
