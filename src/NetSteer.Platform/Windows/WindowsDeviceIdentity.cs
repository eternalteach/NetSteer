using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NetSteer.Platform.Windows;

/// <summary>
/// 장치 키는 로컬 컴퓨터 범위의 CNG 키(Microsoft Software Key Storage Provider, 내보내기 불가),
/// 장치 인증서는 로컬 컴퓨터 "개인"(My) 저장소. 서비스(LocalSystem)만 쓰므로 사용자 범위에 두지 않는다.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDeviceIdentity : IDeviceIdentity
{
    private static readonly CngProvider Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;

    public ECDsa CreateKey(string name)
    {
        DeviceKeyNames.Check(name);
        if (CngKey.Exists(name, Provider, CngKeyOpenOptions.MachineKey))
        {
            throw new InvalidOperationException($"장치 키 '{name}'이 이미 있습니다.");
        }

        var parameters = new CngKeyCreationParameters
        {
            Provider = Provider,
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            KeyUsage = CngKeyUsages.Signing,
        };
        using var key = CngKey.Create(CngAlgorithm.ECDsaP256, name, parameters);
        return new ECDsaCng(key);
    }

    public ECDsa? OpenKey(string name)
    {
        DeviceKeyNames.Check(name);
        if (!CngKey.Exists(name, Provider, CngKeyOpenOptions.MachineKey))
        {
            return null;
        }

        using var key = CngKey.Open(name, Provider, CngKeyOpenOptions.MachineKey);
        return new ECDsaCng(key);
    }

    public void DeleteKey(string name)
    {
        DeviceKeyNames.Check(name);
        if (CngKey.Exists(name, Provider, CngKeyOpenOptions.MachineKey))
        {
            using var key = CngKey.Open(name, Provider, CngKeyOpenOptions.MachineKey);
            key.Delete();
        }
    }

    public X509Certificate2 Install(string keyName, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var key = OpenKey(keyName) ?? throw new InvalidOperationException($"장치 키 '{keyName}'이 없습니다.");

        // 저장된 CNG 키로 CopyWithPrivateKey를 하면 인증서가 그 키 이름을 가리킨다(키 자체는 복사되지 않음).
        using var linked = certificate.CopyWithPrivateKey(key);
        using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
        {
            store.Open(OpenFlags.ReadWrite);
            store.Add(linked);
        }

        return Find(linked.Thumbprint) ?? throw new InvalidOperationException("저장한 장치 인증서를 다시 찾지 못했습니다.");
    }

    public X509Certificate2? Find(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        var certificate = found.Count == 1 && found[0].HasPrivateKey ? found[0] : null;
        foreach (var other in found.Where(c => !ReferenceEquals(c, certificate)))
        {
            other.Dispose();
        }

        return certificate;
    }

    public void Remove(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false))
        {
            store.Remove(certificate);
            certificate.Dispose();
        }
    }
}
