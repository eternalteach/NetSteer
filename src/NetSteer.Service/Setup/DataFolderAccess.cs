namespace NetSteer.Service.Setup;

public enum AccessPrincipal
{
    System,
    Administrators,
    Users,
}

public enum AccessLevel
{
    Full,
    Read,
}

public sealed record AccessGrant(AccessPrincipal Principal, AccessLevel Level);

/// <summary>한 폴더나 파일의 권한. 상속을 끊고 이 목록만 둔다(폴더면 아래로 물려준다).</summary>
public sealed record FolderAccessRule(string Path, bool IsDirectory, IReadOnlyList<AccessGrant> Grants);

/// <summary>권한을 실제로 적용한다. Windows에서만 의미가 있다.</summary>
public interface IFolderAccess
{
    void Apply(FolderAccessRule rule);

    /// <summary>비밀 파일(등록 토큰)을 처음부터 SYSTEM·Administrators만 읽을 수 있게 만든다. 잠깐이라도 넓은 권한으로 남지 않게.</summary>
    void WriteSecret(string path, string text);
}

/// <summary>로컬 그룹("NetSteer Operators") 만들기와 지우기.</summary>
public interface ILocalGroups
{
    /// <summary>없으면 만든다. 이미 있으면 그대로 둔다.</summary>
    void Ensure(string group, string description);

    /// <summary>이미 들어 있는 구성원은 건너뛴다.</summary>
    void AddMembers(string group, IReadOnlyList<string> members);

    /// <summary>없으면 아무것도 하지 않는다.</summary>
    void Delete(string group);
}

/// <summary>
/// C:\ProgramData\NetSteer 권한. SYSTEM과 Administrators만 바꿀 수 있고 일반 사용자는 읽기만 한다(설계 "권한, 배포, 영속성").
/// 등록 상태·저널·등록 토큰은 일반 사용자가 읽지도 못하게 한다.
/// </summary>
public static class DataFolderAccess
{
    private static readonly AccessGrant[] AdminsOnly =
    [
        new(AccessPrincipal.System, AccessLevel.Full),
        new(AccessPrincipal.Administrators, AccessLevel.Full),
    ];

    public static IReadOnlyList<FolderAccessRule> Plan(string root) =>
    [
        new(root, IsDirectory: true, [.. AdminsOnly, new AccessGrant(AccessPrincipal.Users, AccessLevel.Read)]),
        new(Path.Combine(root, "agent"), IsDirectory: true, AdminsOnly),
        new(Path.Combine(root, "journal"), IsDirectory: true, AdminsOnly),
        new(Path.Combine(root, "enrollment-token.txt"), IsDirectory: false, AdminsOnly),
    ];
}
