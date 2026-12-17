namespace NetSteer.Tests.Support;

internal static class Ids
{
    public const string Wired = "aaaaaaaa-0000-0000-0000-000000000001";
    public const string Wifi = "aaaaaaaa-0000-0000-0000-000000000002";
    public const string Equip = "aaaaaaaa-0000-0000-0000-000000000003";
    public const string Tether = "aaaaaaaa-0000-0000-0000-000000000004";
    public const string Vpn = "aaaaaaaa-0000-0000-0000-000000000005";

    public static Guid WiredGuid => Guid.Parse(Wired);
    public static Guid WifiGuid => Guid.Parse(Wifi);
    public static Guid EquipGuid => Guid.Parse(Equip);
    public static Guid TetherGuid => Guid.Parse(Tether);
    public static Guid VpnGuid => Guid.Parse(Vpn);
}
