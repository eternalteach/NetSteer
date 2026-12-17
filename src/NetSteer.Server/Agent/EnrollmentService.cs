using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Agent;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;

namespace NetSteer.Server.Agent;

/// <summary>등록 토큰, 등록 요청, 승인·거절·폐기, 인증서 발급과 갱신(설계 "PC 등록 순서").</summary>
public sealed class EnrollmentService(ServerDb db, IDeviceCertificateIssuer issuer, AuditLog audit, TimeProvider time)
{
    public static readonly TimeSpan DefaultTokenLifetime = TimeSpan.FromHours(24);
    public static readonly TimeSpan MaxTokenLifetime = TimeSpan.FromDays(30);
    public const int MaxTokenUses = 1000;

    /// <summary>토큰 문제는 이유를 나누지 않고 한 문장으로 답한다(토큰 추측을 돕지 않도록).</summary>
    public const string TokenRefused = "등록 토큰이 맞지 않거나 쓸 수 없습니다.";

    public static string HashToken(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    /// <summary>토큰을 만든다. 원문은 이 반환값에만 있고 서버에는 해시만 남는다.</summary>
    public async Task<(string Token, EnrollmentToken Record)> CreateTokenAsync(string groupId, TimeSpan lifetime, int uses, string user, CancellationToken cancellationToken = default)
    {
        if (lifetime < TimeSpan.FromMinutes(10) || lifetime > MaxTokenLifetime)
        {
            throw new RejectedException("토큰 유효 기간은 10분 이상 30일 이하여야 합니다.");
        }

        if (uses is < 1 or > MaxTokenUses)
        {
            throw new RejectedException($"사용 횟수는 1 이상 {MaxTokenUses} 이하여야 합니다.");
        }

        _ = await db.Groups.FindAsync([groupId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException($"그룹 {groupId}이 없습니다.");
        var token = "nst_" + Base64Url(RandomNumberGenerator.GetBytes(32));
        var now = time.GetUtcNow();
        var record = new EnrollmentToken
        {
            Id = Guid.NewGuid(),
            GroupId = groupId,
            Hash = HashToken(token),
            CreatedAt = now,
            CreatedBy = user,
            ExpiresAt = now + lifetime,
            UsesLeft = uses,
        };
        db.EnrollmentTokens.Add(record);
        audit.Record(user, AuditActions.TokenCreated, groupId, $"토큰 {record.Id:D}, {uses}회, {record.ExpiresAt:u}까지");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return (token, record);
    }

    public async Task RevokeTokenAsync(Guid tokenId, string user, CancellationToken cancellationToken = default)
    {
        var token = await db.EnrollmentTokens.FindAsync([tokenId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException("그런 토큰이 없습니다.");
        token.RevokedAt ??= time.GetUtcNow();
        audit.Record(user, AuditActions.TokenRevoked, token.GroupId, $"토큰 {tokenId:D}");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>PC의 첫 접속. 토큰이 맞으면 승인 대기 PC를 만든다.</summary>
    public async Task<EnrollResponse> EnrollAsync(EnrollRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var name = CleanName(request.DeviceName);
        string spki;
        try
        {
            spki = CertificateSigningRequests.ReadPublicKey(request.Csr);
        }
        catch (CryptographicException ex)
        {
            throw new RejectedException(ex.Message, ex);
        }

        var now = time.GetUtcNow();
        var hash = HashToken(request.Token ?? string.Empty);
        var token = await db.EnrollmentTokens.SingleOrDefaultAsync(t => t.Hash == hash, cancellationToken).ConfigureAwait(false);
        if (token is null || token.RevokedAt is not null || now >= token.ExpiresAt || token.UsesLeft <= 0)
        {
            throw new RejectedException(TokenRefused);
        }

        token.UsesLeft--;
        var device = new Device
        {
            Id = Guid.NewGuid(),
            GroupId = token.GroupId,
            Name = name,
            State = EnrollState.Pending,
            EnrolledAt = now,
            EnrollmentTokenId = token.Id,
            PublicKeySpki = spki,
        };
        db.Devices.Add(device);
        audit.Record(AuditLog.AgentUser, AuditActions.EnrollRequested, device.Id.ToString("D"), $"{name}, 그룹 {token.GroupId}, 토큰 {token.Id:D}");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new EnrollResponse(device.Id, EnrollState.Pending);
    }

    /// <summary>승인 여부. 등록한 키로 서명한 확인이 아니면 null(그런 PC가 없는 것과 같게 답한다).</summary>
    public async Task<EnrollStatusResponse?> StatusAsync(EnrollStatusRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var now = time.GetUtcNow();
        if ((request.Timestamp - now).Duration() > EnrollmentProof.MaxSkew)
        {
            return null;
        }

        var device = await db.Devices.FindAsync([request.DeviceId], cancellationToken).ConfigureAwait(false);
        if (device is null || !ProofIsValid(device.PublicKeySpki, request))
        {
            return null;
        }

        return device.State == EnrollState.Approved
            ? new EnrollStatusResponse(EnrollState.Approved) { Certificate = device.CertificatePem, IssuerCertificate = issuer.IssuerCertificate.ExportCertificatePem() }
            : new EnrollStatusResponse(device.State);
    }

    public async Task ApproveAsync(Guid deviceId, string user, CancellationToken cancellationToken = default)
    {
        var device = await PendingDeviceAsync(deviceId, cancellationToken).ConfigureAwait(false);
        var now = time.GetUtcNow();
        Install(device, issuer.Issue(device.Id, device.PublicKeySpki, now));
        device.State = EnrollState.Approved;
        device.DecidedBy = user;
        device.DecidedAt = now;
        audit.Record(user, AuditActions.DeviceApproved, device.Id.ToString("D"), device.Name);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task RejectAsync(Guid deviceId, string user, CancellationToken cancellationToken = default)
    {
        var device = await PendingDeviceAsync(deviceId, cancellationToken).ConfigureAwait(false);
        device.State = EnrollState.Rejected;
        device.DecidedBy = user;
        device.DecidedAt = time.GetUtcNow();
        audit.Record(user, AuditActions.DeviceRejected, device.Id.ToString("D"), device.Name);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>PC 폐기. 그 PC의 인증서는 다음 접속부터 거부된다.</summary>
    public async Task RevokeDeviceAsync(Guid deviceId, string user, CancellationToken cancellationToken = default)
    {
        var device = await db.Devices.FindAsync([deviceId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException("그런 PC가 없습니다.");
        device.State = EnrollState.Revoked;
        device.DecidedBy = user;
        device.DecidedAt = time.GetUtcNow();
        device.CertificateSerial = null;
        device.PreviousCertificateSerial = null;
        audit.Record(user, AuditActions.DeviceRevoked, device.Id.ToString("D"), device.Name);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task SetPilotAsync(Guid deviceId, bool pilot, string user, CancellationToken cancellationToken = default)
    {
        var device = await db.Devices.FindAsync([deviceId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException("그런 PC가 없습니다.");
        device.Pilot = pilot;
        audit.Record(user, AuditActions.DevicePilot, device.Id.ToString("D"), pilot ? "시범 PC로 지정" : "시범 PC 해제");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// 인증서 갱신. 새 인증서가 처음 쓰일 때까지 이전 인증서도 받는다. 응답을 못 받은 PC가 다시 갱신해도
    /// 처음의(실제로 쓰던) 인증서는 계속 받아들인다.
    /// </summary>
    public async Task<RenewResponse> RenewAsync(Device device, RenewRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(request);
        string spki;
        try
        {
            spki = CertificateSigningRequests.ReadPublicKey(request.Csr);
        }
        catch (CryptographicException ex)
        {
            throw new RejectedException(ex.Message, ex);
        }

        device.PreviousCertificateSerial ??= device.CertificateSerial;
        device.PublicKeySpki = spki;
        using var certificate = issuer.Issue(device.Id, spki, time.GetUtcNow());
        Install(device, certificate);
        audit.Record(AuditLog.AgentUser, AuditActions.CertificateRenewed, device.Id.ToString("D"), $"{device.CertificateExpiresAt:u}까지");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new RenewResponse(device.CertificatePem!, issuer.IssuerCertificate.ExportCertificatePem());
    }

    internal static string CleanName(string? name) =>
        TryCleanName(name, out var clean) ? clean : throw new RejectedException("PC 이름은 1~64자이고 제어 문자가 없어야 합니다.");

    internal static bool TryCleanName(string? name, out string clean)
    {
        clean = (name ?? string.Empty).Trim();
        return clean.Length is > 0 and <= 64 && !clean.Any(char.IsControl);
    }

    private static void Install(Device device, System.Security.Cryptography.X509Certificates.X509Certificate2 certificate)
    {
        device.CertificatePem = certificate.ExportCertificatePem();
        device.CertificateSerial = certificate.SerialNumber;
        device.CertificateExpiresAt = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
    }

    private static bool ProofIsValid(string spki, EnrollStatusRequest request)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(spki), out _);
            return key.VerifyData(
                EnrollmentProof.Bytes(request.DeviceId, request.Timestamp),
                Convert.FromBase64String(request.Signature ?? string.Empty),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private async Task<Device> PendingDeviceAsync(Guid deviceId, CancellationToken cancellationToken)
    {
        var device = await db.Devices.FindAsync([deviceId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException("그런 PC가 없습니다.");
        return device.State == EnrollState.Pending ? device : throw new RejectedException($"{device.Name}은 승인 대기 중이 아닙니다.");
    }
}
