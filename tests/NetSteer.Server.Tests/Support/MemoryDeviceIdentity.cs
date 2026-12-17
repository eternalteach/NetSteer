using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetSteer.Platform;

namespace NetSteer.Server.Tests.Support;

/// <summary>메모리 안 장치 키와 인증서 저장소(NetSteer.Tests의 것과 같다).</summary>
internal sealed class MemoryDeviceIdentity : IDeviceIdentity, IDisposable
{
    public Dictionary<string, ECDsa> Keys { get; } = new(StringComparer.Ordinal);

    public Dictionary<string, X509Certificate2> Certificates { get; } = new(StringComparer.OrdinalIgnoreCase);

    public ECDsa CreateKey(string name)
    {
        DeviceKeyNames.Check(name);
        if (Keys.ContainsKey(name))
        {
            throw new InvalidOperationException("이미 있음");
        }

        Keys[name] = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return OpenKey(name)!;
    }

    public ECDsa? OpenKey(string name)
    {
        if (!Keys.TryGetValue(name, out var key))
        {
            return null;
        }

        // 호출하는 쪽이 Dispose해도 저장소의 키는 남도록 복사본을 준다.
        var copy = ECDsa.Create();
        copy.ImportParameters(key.ExportParameters(includePrivateParameters: true));
        return copy;
    }

    public void DeleteKey(string name)
    {
        if (Keys.Remove(name, out var key))
        {
            key.Dispose();
        }
    }

    public X509Certificate2 Install(string keyName, X509Certificate2 certificate)
    {
        using var linked = certificate.CopyWithPrivateKey(Keys[keyName]);
        var stored = X509CertificateLoader.LoadPkcs12(linked.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
        Certificates[stored.Thumbprint] = stored;
        return Find(stored.Thumbprint)!;
    }

    public X509Certificate2? Find(string thumbprint) =>
        Certificates.TryGetValue(thumbprint, out var c) ? X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable) : null;

    public void Remove(string thumbprint)
    {
        if (Certificates.Remove(thumbprint, out var c))
        {
            c.Dispose();
        }
    }

    public void Dispose()
    {
        foreach (var key in Keys.Values)
        {
            key.Dispose();
        }

        foreach (var certificate in Certificates.Values)
        {
            certificate.Dispose();
        }
    }
}
