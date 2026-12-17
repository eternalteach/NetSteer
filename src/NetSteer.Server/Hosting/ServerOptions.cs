namespace NetSteer.Server.Hosting;

/// <summary>appsettings.json의 "NetSteer" 절.</summary>
public sealed class ServerOptions
{
    public const string Section = "NetSteer";

    /// <summary>데이터베이스, 키, 인증서를 두는 폴더. 상대 경로면 프로그램 폴더 기준.</summary>
    public string DataDirectory { get; set; } = "data";

    public string Database { get; set; } = "netsteer.db";

    public AgentApiOptions AgentApi { get; set; } = new();

    public AdminSiteOptions AdminSite { get; set; } = new();

    /// <summary>서버 TLS 인증서(PFX). 비우면 처음 시작할 때 자체 서명 인증서를 만든다.</summary>
    public string? Certificate { get; set; }

    public string? CertificatePassword { get; set; }

    /// <summary>자체 서명 인증서에 넣을 서버 이름(PC가 접속할 주소).</summary>
    public IList<string> ServerNames { get; } = [];

    public int CheckInSeconds { get; set; } = 60;

    public int StatusRetentionDays { get; set; } = 90;

    public int IdleLogoutMinutes { get; set; } = 30;

    public string ResolveDataDirectory(string contentRoot) => Path.GetFullPath(DataDirectory, contentRoot);
}

public sealed class AgentApiOptions
{
    public int Port { get; set; } = 8443;
}

public sealed class AdminSiteOptions
{
    public int Port { get; set; } = 9443;

    /// <summary>관리 화면에 들어올 수 있는 주소 대역(CIDR). 비우면 서버 자신(localhost)에서만 열린다.</summary>
    public IList<string> AllowedRanges { get; } = [];
}
