using System.Security.Cryptography;
using NetSteer.Platform;
using NetSteer.Platform.Windows;
using NetSteer.PolicyTool;

ISigningKeyStore keys = OperatingSystem.IsWindows() ? new TpmSigningKeyStore() : new NoTpmKeyStore();
var tool = new PolicyToolApp(keys, TimeProvider.System, Console.In, Console.Out, Console.Error, Environment.CurrentDirectory);
return tool.Run(args);

/// <summary>Windows가 아니면 TPM 서명을 쓸 수 없다. 소프트웨어 키로 대신하지 않는다.</summary>
internal sealed class NoTpmKeyStore : ISigningKeyStore
{
    private const string Message = "TPM 서명 키는 Windows에서만 쓸 수 있습니다.";

    public SigningKeyInfo Create(string name) => throw new CryptographicException(Message);

    public SigningKeyInfo? Find(string name) => throw new CryptographicException(Message);

    public ECDsa Open(string name) => throw new CryptographicException(Message);
}
