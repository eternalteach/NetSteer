using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace NetSteer.Service.Setup;

/// <summary>Windows 파일 권한. 상속을 끊고 계획한 권한만 둔다.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsFolderAccess : IFolderAccess
{
    public void Apply(FolderAccessRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (rule.IsDirectory)
        {
            Directory.CreateDirectory(rule.Path);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var grant in rule.Grants)
            {
                security.AddAccessRule(new FileSystemAccessRule(Sid(grant.Principal), Rights(grant.Level),
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            }

            new DirectoryInfo(rule.Path).SetAccessControl(security);
        }
        else if (File.Exists(rule.Path))
        {
            new FileInfo(rule.Path).SetAccessControl(FileSecurityFor(rule.Grants));
        }
    }

    public void WriteSecret(string path, string text)
    {
        ArgumentNullException.ThrowIfNull(path);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);

        // 이미 있는 파일에 덮어쓰면 그 파일의 권한이 남는다. 지우고 처음부터 좁은 권한으로 만든다.
        File.Delete(path);
        var security = FileSecurityFor([new AccessGrant(AccessPrincipal.System, AccessLevel.Full), new AccessGrant(AccessPrincipal.Administrators, AccessLevel.Full)]);
        using var stream = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, security);
        stream.Write(Encoding.UTF8.GetBytes(text));
    }

    private static FileSecurity FileSecurityFor(IEnumerable<AccessGrant> grants)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var grant in grants)
        {
            security.AddAccessRule(new FileSystemAccessRule(Sid(grant.Principal), Rights(grant.Level), AccessControlType.Allow));
        }

        return security;
    }

    private static FileSystemRights Rights(AccessLevel level) =>
        level == AccessLevel.Full ? FileSystemRights.FullControl : FileSystemRights.ReadAndExecute;

    internal static SecurityIdentifier Sid(AccessPrincipal principal) => principal switch
    {
        AccessPrincipal.System => new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
        AccessPrincipal.Administrators => new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        AccessPrincipal.Users => new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
        _ => throw new ArgumentOutOfRangeException(nameof(principal), principal, null),
    };
}

/// <summary>로컬 그룹(netapi32).</summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsLocalGroups : ILocalGroups
{
    private const uint Success = 0;
    private const uint GroupExists = 2223; // NERR_GroupExists
    private const uint AliasExists = 1379; // ERROR_ALIAS_EXISTS
    private const uint MemberInAlias = 1378; // ERROR_MEMBER_IN_ALIAS
    private const uint GroupNotFound = 2220; // NERR_GroupNotFound
    private const uint NoSuchAlias = 1376; // ERROR_NO_SUCH_ALIAS

    public void Ensure(string group, string description)
    {
        var name = Marshal.StringToHGlobalUni(group);
        var comment = Marshal.StringToHGlobalUni(description);
        try
        {
            var info = new LocalGroupInfo1 { Name = name, Comment = comment };
            var status = NetLocalGroupAdd(IntPtr.Zero, 1, in info, out _);
            if (status is not (Success or GroupExists or AliasExists))
            {
                throw Failure($"로컬 그룹 '{group}'을 만들지 못함", status);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(name);
            Marshal.FreeHGlobal(comment);
        }
    }

    public void AddMembers(string group, IReadOnlyList<string> members)
    {
        ArgumentNullException.ThrowIfNull(members);
        foreach (var member in members)
        {
            var account = Marshal.StringToHGlobalUni(member);
            try
            {
                var status = NetLocalGroupAddMembers(IntPtr.Zero, group, 3, in account, 1);
                if (status is not (Success or MemberInAlias))
                {
                    throw Failure($"'{member}'을 로컬 그룹 '{group}'에 넣지 못함", status);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(account);
            }
        }
    }

    public void Delete(string group)
    {
        var status = NetLocalGroupDel(IntPtr.Zero, group);
        if (status is not (Success or GroupNotFound or NoSuchAlias))
        {
            throw Failure($"로컬 그룹 '{group}'을 지우지 못함", status);
        }
    }

    private static Win32Exception Failure(string what, uint status) => new((int)status, $"{what} (오류 {status})");

    [StructLayout(LayoutKind.Sequential)]
    private struct LocalGroupInfo1
    {
        public IntPtr Name;
        public IntPtr Comment;
    }

    [LibraryImport("netapi32.dll")]
    private static partial uint NetLocalGroupAdd(IntPtr server, uint level, in LocalGroupInfo1 buffer, out uint parameterError);

    // LOCALGROUP_MEMBERS_INFO_3은 "도메인\이름" 문자열 포인터 하나뿐인 구조체다.
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint NetLocalGroupAddMembers(IntPtr server, string group, uint level, in IntPtr members, uint count);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint NetLocalGroupDel(IntPtr server, string group);
}
