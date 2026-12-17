using System.Security.Cryptography.X509Certificates;
using NetSteer.Contracts.Agent;
using NetSteer.Server.Data;

namespace NetSteer.Server.Agent;

/// <summary>
/// 상호 TLS 요청의 장치 확인. 서버가 발급한 기한 안의 인증서이고, 그 PC가 승인 상태이며, 일련번호가 지금(또는 갱신 직전) 인증서와 같아야 한다.
/// 접속할 때마다 데이터베이스를 보므로 폐기는 바로 적용된다.
/// </summary>
public sealed class DeviceAuthenticator(ServerDb db, IDeviceCertificateIssuer issuer, TimeProvider time)
{
    public async Task<Device?> AuthenticateAsync(X509Certificate2? certificate, CancellationToken cancellationToken = default)
    {
        if (certificate is null || !issuer.Validate(certificate, time.GetUtcNow()))
        {
            return null;
        }

        var name = certificate.GetNameInfo(X509NameType.SimpleName, false);
        if (!Guid.TryParseExact(name, "D", out var deviceId))
        {
            return null;
        }

        var device = await db.Devices.FindAsync([deviceId], cancellationToken).ConfigureAwait(false);
        if (device is null || device.State != EnrollState.Approved)
        {
            return null;
        }

        var serial = certificate.SerialNumber;
        if (string.Equals(serial, device.CertificateSerial, StringComparison.OrdinalIgnoreCase))
        {
            if (device.PreviousCertificateSerial is not null)
            {
                device.PreviousCertificateSerial = null;
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            }

            return device;
        }

        return string.Equals(serial, device.PreviousCertificateSerial, StringComparison.OrdinalIgnoreCase) ? device : null;
    }
}
