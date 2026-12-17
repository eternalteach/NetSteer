using System.Text;
using NetSteer.Server.Auth;

namespace NetSteer.Server.Tests;

public sealed class TotpTests
{
    private static readonly byte[] RfcKey = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]
    [InlineData(59, "287082")]
    [InlineData(1111111109, "081804")]
    [InlineData(1111111111, "050471")]
    [InlineData(2000000000, "279037")]
    public void Matches_rfc_6238_vectors(long unixSeconds, string expected)
    {
        Assert.Equal(expected, Totp.Code(RfcKey, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixSeconds))));
    }

    [Fact]
    public void Accepts_one_step_either_side_and_returns_the_step()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var step = Totp.StepAt(now);
        Assert.Equal(step, Totp.Match(RfcKey, Totp.Code(RfcKey, step), now));
        Assert.Equal(step - 1, Totp.Match(RfcKey, Totp.Code(RfcKey, step - 1), now));
        Assert.Equal(step + 1, Totp.Match(RfcKey, Totp.Code(RfcKey, step + 1), now));
        Assert.Null(Totp.Match(RfcKey, Totp.Code(RfcKey, step - 2), now));
        Assert.Null(Totp.Match(RfcKey, Totp.Code(RfcKey, step + 2), now));
        Assert.Equal(step, Totp.Match(RfcKey, Totp.Code(RfcKey, step).Insert(3, " "), now));
        Assert.Null(Totp.Match(RfcKey, "12345", now));
        Assert.Null(Totp.Match(RfcKey, "abcdef", now));
        Assert.Null(Totp.Match(RfcKey, null, now));
    }

    [Fact]
    public void Base32_round_trips_and_reads_authenticator_keys()
    {
        Assert.Equal("Hello!"u8.ToArray().Concat(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }), Base32.Decode("JBSWY3DPEHPK3PXP"));
        Assert.Equal("JBSWY3DPEHPK3PXP", Base32.Encode(Base32.Decode("jbsw y3dp ehpk 3pxp")));
        var random = System.Security.Cryptography.RandomNumberGenerator.GetBytes(20);
        Assert.Equal(random, Base32.Decode(Base32.Encode(random)));
        Assert.Throws<FormatException>(() => Base32.Decode("ABC1"));
    }

    [Fact]
    public void Uri_is_what_authenticator_apps_read()
    {
        Assert.Equal("otpauth://totp/NetSteer:kim%40corp?secret=JBSWY3DPEHPK3PXP&issuer=NetSteer&digits=6&period=30", Totp.Uri("NetSteer", "kim@corp", "JBSWY3DPEHPK3PXP"));
    }
}
