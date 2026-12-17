using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NetSteer.Contracts.Agent;
using NetSteer.Core.Configuration;

namespace NetSteer.Service.Agent;

/// <summary>회사 서버의 에이전트 API(/agent/v1). 등록과 상태 확인은 장치 인증서 없이, 나머지는 상호 TLS로 부른다.</summary>
public interface IAgentApi
{
    Task<EnrollResponse> EnrollAsync(EnrollRequest request, CancellationToken cancellationToken);

    Task<EnrollStatusResponse> EnrollStatusAsync(EnrollStatusRequest request, CancellationToken cancellationToken);

    Task<CheckInResponse> CheckInAsync(X509Certificate2 certificate, StatusReport report, CancellationToken cancellationToken);

    Task<RenewResponse> RenewAsync(X509Certificate2 certificate, RenewRequest request, CancellationToken cancellationToken);
}

/// <summary>서버가 요청을 받았지만 거절했다(400, 401, 404 등). 서버에 닿지 못한 것과 구별한다.</summary>
public sealed class AgentApiException : Exception
{
    public AgentApiException()
    {
    }

    public AgentApiException(string message)
        : base(message)
    {
    }

    public AgentApiException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public AgentApiException(HttpStatusCode status, string message)
        : base(message)
    {
        Status = status;
    }

    public HttpStatusCode Status { get; }
}

/// <summary>
/// 서버 확인 방법: 서버 공개 키 지문 고정, 또는 사내 CA. 둘 다 없으면 어떤 서버도 믿지 않는다.
/// 지문을 고정하면 자체 서명 인증서라도 그 키를 가진 서버만 받는다.
/// </summary>
public sealed class ServerTrust
{
    private readonly byte[]? _pin;
    private readonly X509Certificate2? _root;

    private ServerTrust(byte[]? pin, X509Certificate2? root)
    {
        _pin = pin;
        _root = root;
    }

    public static ServerTrust Pinned(string fingerprint)
    {
        ArgumentNullException.ThrowIfNull(fingerprint);
        var hex = new string([.. fingerprint.Where(c => c is not (':' or ' ' or '-'))]);
        if (hex.Length != 64 || !hex.All(Uri.IsHexDigit))
        {
            throw new FormatException("서버 지문은 SHA-256 16진수 64자여야 합니다.");
        }

        return new ServerTrust(Convert.FromHexString(hex), null);
    }

    public static ServerTrust CompanyCa(X509Certificate2 root) => new(null, root ?? throw new ArgumentNullException(nameof(root)));

    /// <summary>설정의 ServerPin 또는 ServerCaFile로 만든다. 둘 다 없거나 읽을 수 없으면 이유를 돌려준다.</summary>
    public static ServerTrust? From(ManagementSettings management, out string? problem)
    {
        ArgumentNullException.ThrowIfNull(management);
        problem = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(management.ServerPin))
            {
                return Pinned(management.ServerPin);
            }

            if (!string.IsNullOrWhiteSpace(management.ServerCaFile))
            {
                return CompanyCa(X509Certificate2.CreateFromPem(File.ReadAllText(management.ServerCaFile)));
            }

            problem = "서버를 확인할 값(서버 지문 또는 사내 CA)이 없어 서버에 접속하지 않습니다.";
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            problem = $"서버 확인 값을 읽지 못했습니다: {ex.Message}";
        }

        return null;
    }

    public bool Accepts(X509Certificate2 certificate, SslPolicyErrors errors)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (_pin is not null)
        {
            var actual = SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo());
            return CryptographicOperations.FixedTimeEquals(actual, _pin);
        }

        if (_root is null || errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch) || errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return chain.Build(certificate);
    }
}

/// <summary>
/// HTTPS 에이전트 API 클라이언트. 서버는 <see cref="ServerTrust"/>로만 확인하고, 장치 인증서가 바뀌면 연결을 새로 만든다
/// (이전 인증서로 맺은 연결을 다시 쓰지 않도록).
/// </summary>
public sealed class ServerConnection : IAgentApi, IDisposable
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);
    private readonly Uri _server;
    private readonly ServerTrust _trust;
    private readonly Lock _gate = new();
    private readonly HttpClient _anonymous;
    private HttpClient? _device;
    private string? _deviceThumbprint;

    public ServerConnection(Uri server, ServerTrust trust)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (server.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("서버 주소는 https만 받습니다.", nameof(server));
        }

        _server = server.AbsoluteUri.EndsWith('/') ? server : new Uri(server.AbsoluteUri + "/");
        _trust = trust ?? throw new ArgumentNullException(nameof(trust));
        _anonymous = Create(null);
    }

    public Task<EnrollResponse> EnrollAsync(EnrollRequest request, CancellationToken cancellationToken) =>
        PostAsync<EnrollRequest, EnrollResponse>(_anonymous, "agent/v1/enroll", request, cancellationToken);

    public Task<EnrollStatusResponse> EnrollStatusAsync(EnrollStatusRequest request, CancellationToken cancellationToken) =>
        PostAsync<EnrollStatusRequest, EnrollStatusResponse>(_anonymous, "agent/v1/enroll/status", request, cancellationToken);

    public Task<CheckInResponse> CheckInAsync(X509Certificate2 certificate, StatusReport report, CancellationToken cancellationToken) =>
        PostAsync<StatusReport, CheckInResponse>(For(certificate), "agent/v1/checkin", report, cancellationToken);

    public Task<RenewResponse> RenewAsync(X509Certificate2 certificate, RenewRequest request, CancellationToken cancellationToken) =>
        PostAsync<RenewRequest, RenewResponse>(For(certificate), "agent/v1/renew", request, cancellationToken);

    public void Dispose()
    {
        _anonymous.Dispose();
        _device?.Dispose();
    }

    private static async Task<TResponse> PostAsync<TRequest, TResponse>(HttpClient client, string path, TRequest request, CancellationToken cancellationToken)
    {
        using var response = await client.PostAsJsonAsync(path, request, ConfigSerializer.Options, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new AgentApiException(response.StatusCode, await ErrorOf(response, cancellationToken).ConfigureAwait(false));
        }

        return await response.Content.ReadFromJsonAsync<TResponse>(ConfigSerializer.Options, cancellationToken).ConfigureAwait(false)
            ?? throw new JsonException($"서버 응답({path})이 비어 있습니다.");
    }

    private static async Task<string> ErrorOf(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String)
            {
                return $"서버가 거절함({(int)response.StatusCode}): {error.GetString()}";
            }
        }
        catch (JsonException)
        {
            // 본문이 JSON이 아니면 상태 코드만 알린다.
        }

        return $"서버가 거절함({(int)response.StatusCode})";
    }

    private HttpClient For(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        lock (_gate)
        {
            if (_device is null || _deviceThumbprint != certificate.Thumbprint)
            {
                _device?.Dispose();
                _device = Create(certificate);
                _deviceThumbprint = certificate.Thumbprint;
            }

            return _device;
        }
    }

    private HttpClient Create(X509Certificate2? certificate)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        };
        handler.SslOptions.RemoteCertificateValidationCallback = (_, remote, _, errors) =>
            remote is not null && _trust.Accepts(remote as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(remote.GetRawCertData()), errors);
        if (certificate is not null)
        {
            handler.SslOptions.ClientCertificates = [certificate];
            handler.SslOptions.LocalCertificateSelectionCallback = (_, _, _, _, _) => certificate;
        }

        return new HttpClient(handler, disposeHandler: true) { BaseAddress = _server, Timeout = RequestTimeout };
    }
}
