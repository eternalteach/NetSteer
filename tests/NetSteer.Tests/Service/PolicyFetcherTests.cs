using System.Security.Cryptography;
using NetSteer.Contracts.Signing;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public sealed class PolicyFetcherTests : IDisposable
{
    private readonly ECDsa _a = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _b = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
    private readonly FakeSource _source = new();

    public void Dispose()
    {
        _a.Dispose();
        _b.Dispose();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private PolicyFetcher Fetcher() =>
        new(_source, new PolicyStore(_dir), new TrustedKeys([TrustedKey.FromPublicKey(_a), TrustedKey.FromPublicKey(_b)], []), "team-a");

    private static PolicyDocument Policy(long version, params string[] revoked) => new()
    {
        Group = "team-a",
        Version = version,
        Settings = EngineFixture.LabConfig(),
        RevokedKeyIds = revoked,
    };

    private void Publish(long version, ECDsa key, params string[] revoked) =>
        _source.Text = EnvelopeSigner.Sign(Policy(version, revoked), key).ToJson();

    [Fact]
    public async Task Newer_signed_policy_is_saved_and_survives_a_restart()
    {
        Publish(3, _a);

        var result = await Fetcher().FetchAsync(CancellationToken.None);

        Assert.Equal(PolicyFetchOutcome.Updated, result.Outcome);
        var restarted = Fetcher();
        Assert.Equal(3, restarted.LoadStored()!.Version);
        Assert.Equal(3, restarted.Current!.Version);
    }

    [Fact]
    public async Task Same_version_is_unchanged_and_not_an_alarm()
    {
        Publish(3, _a);
        var fetcher = Fetcher();
        await fetcher.FetchAsync(CancellationToken.None);

        var again = await fetcher.FetchAsync(CancellationToken.None);

        Assert.Equal(PolicyFetchOutcome.Unchanged, again.Outcome);
    }

    [Fact]
    public async Task Unreachable_source_or_bad_signature_keeps_the_last_policy()
    {
        Publish(3, _a);
        var fetcher = Fetcher();
        await fetcher.FetchAsync(CancellationToken.None);

        _source.Fail = true;
        var offline = await fetcher.FetchAsync(CancellationToken.None);
        Assert.Equal(PolicyFetchOutcome.Kept, offline.Outcome);
        Assert.Contains("받지 못함", offline.Reason, StringComparison.Ordinal);

        _source.Fail = false;
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Publish(4, stranger);
        var forged = await fetcher.FetchAsync(CancellationToken.None);
        Assert.Equal(PolicyFetchOutcome.Kept, forged.Outcome);
        Assert.Contains(nameof(VerifyFailure.UnknownKey), forged.Reason, StringComparison.Ordinal);
        Assert.Equal(3, fetcher.Current!.Version);
    }

    [Fact]
    public async Task Revoked_keys_are_remembered_even_when_a_later_policy_omits_them()
    {
        var bId = TrustedKey.FromPublicKey(_b).KeyId;
        Publish(2, _a, bId);
        await Fetcher().FetchAsync(CancellationToken.None);
        Publish(3, _a);
        await Fetcher().FetchAsync(CancellationToken.None);

        Publish(4, _b);
        var result = await Fetcher().FetchAsync(CancellationToken.None);

        Assert.Equal(PolicyFetchOutcome.Kept, result.Outcome);
        Assert.Contains(nameof(VerifyFailure.RevokedKey), result.Reason, StringComparison.Ordinal);
    }

    private sealed class FakeSource : IPolicySource
    {
        public string Text { get; set; } = "";

        public bool Fail { get; set; }

        public Task<string> ReadAsync(CancellationToken cancellationToken) =>
            Fail ? throw new IOException("공유 폴더에 닿을 수 없음") : Task.FromResult(Text);
    }
}
