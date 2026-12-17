using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using NetSteer.Service.Setup;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service.Setup;

/// <summary>실제 Windows 권한과 로컬 그룹. 관리자 권한이 있는 Windows(CI)에서만 돈다.</summary>
public sealed class WindowsSetupTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static HashSet<string> Holders(AuthorizationRuleCollection rules) =>
        [.. rules.OfType<FileSystemAccessRule>().Select(r => r.IdentityReference.Value)];

    [SupportedOSPlatform("windows")]
    private static bool Exists(string group)
    {
        try
        {
            new NTAccount(group).Translate(typeof(SecurityIdentifier));
            return true;
        }
        catch (IdentityNotMappedException)
        {
            return false;
        }
    }

    [WindowsAdminFact]
    public void Data_folder_plan_keeps_ordinary_users_out_of_secrets()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var access = new WindowsFolderAccess();
        foreach (var rule in DataFolderAccess.Plan(_dir))
        {
            access.Apply(rule);
        }

        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Value;
        var root = new DirectoryInfo(_dir).GetAccessControl();
        Assert.True(root.AreAccessRulesProtected);
        Assert.Contains(users, Holders(root.GetAccessRules(true, true, typeof(SecurityIdentifier))));
        var agent = new DirectoryInfo(Path.Combine(_dir, "agent")).GetAccessControl();
        Assert.DoesNotContain(users, Holders(agent.GetAccessRules(true, true, typeof(SecurityIdentifier))));
    }

    [WindowsAdminFact]
    public void Secret_file_is_created_for_system_and_administrators_only()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var path = Path.Combine(_dir, "enrollment-token.txt");
        new WindowsFolderAccess().WriteSecret(path, "first");
        new WindowsFolderAccess().WriteSecret(path, "second");

        Assert.Equal("second", File.ReadAllText(path));
        var holders = Holders(new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)));
        string[] expected = [new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value];
        Assert.Equal(expected.Order(StringComparer.Ordinal), holders.Order(StringComparer.Ordinal));
    }

    [WindowsAdminFact]
    public void Local_group_is_created_once_filled_and_deleted()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var name = "NetSteer Test " + Guid.NewGuid().ToString("N")[..8];
        var groups = new WindowsLocalGroups();
        try
        {
            groups.Ensure(name, "시험");
            groups.Ensure(name, "시험"); // 두 번째는 그대로 둔다.
            groups.AddMembers(name, [@"NT AUTHORITY\INTERACTIVE"]);
            groups.AddMembers(name, [@"NT AUTHORITY\INTERACTIVE"]); // 이미 있으면 건너뛴다.

            Assert.True(Exists(name));
        }
        finally
        {
            groups.Delete(name);
        }

        Assert.False(Exists(name));
        groups.Delete(name); // 없으면 아무것도 하지 않는다.
    }
}
