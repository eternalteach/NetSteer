using NetSteer.App.Core;
using NetSteer.Contracts.Signing;
using NetSteer.Core;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;

namespace NetSteer.Server.Web;

/// <summary>
/// 그룹 정책 편집 화면 뒤 판단. 3단계 설정 프로그램의 정책 편집(PolicyEditSession, SettingsDraft, RuleEditor, NetworkEditor)을
/// 그대로 쓰고, 미리보기는 PolicyComparer 요약과 설정 검사(ConfigValidator) 결과다. 서명은 관리자 PC에서 한다.
/// </summary>
public sealed class PolicyEditor
{
    private Rule? _ruleBefore;
    private NetworkProfile? _networkBefore;

    /// <param name="group">그룹 id.</param>
    /// <param name="previous">마지막 배포본(비교 기준). 없으면 처음 배포.</param>
    /// <param name="draft">[배포 준비]로 만든 본문. 있으면 그것을 이어서 고치고, 없으면 마지막 배포본을 고친다.</param>
    public PolicyEditor(string group, PolicyDocument? previous, PolicyDocument? draft)
    {
        var body = draft ?? previous ?? new PolicyDocument { Group = group, Version = 1, Settings = new NetSteerConfig() };
        Session = PolicyEditSession.Continue(body, previous);
        AllowLocalRules = body.Locks.AllowLocalRules;
        AllowPause = body.Locks.AllowPause;
        AllowUnmanage = body.Locks.AllowUnmanage;
        ProtectedApps = Join(body.Protected.Apps);
        ProtectedDomains = Join(body.Protected.Domains);
        ProtectedPrefixes = Join(body.Protected.Prefixes);
        LoadPrimary();
    }

    public PolicyEditSession Session { get; }

    public SettingsDraft Draft => Session.Draft;

    public RuleEditor Rule { get; } = new();

    public NetworkEditor Network { get; } = new();

    /// <summary>규칙 편집 칸이 열려 있는지.</summary>
    public bool EditingRule { get; private set; }

    public bool EditingNetwork { get; private set; }

    /// <summary>마지막 편집 작업이 거부된 이유.</summary>
    public IReadOnlyList<string> Errors { get; private set; } = [];

    public bool AllowLocalRules { get; set; }

    public bool AllowPause { get; set; }

    public bool AllowUnmanage { get; set; }

    /// <summary>보호 목록에 더할 앱 경로, 도메인, 대역. 한 줄에 하나.</summary>
    public string ProtectedApps { get; set; }

    public string ProtectedDomains { get; set; }

    public string ProtectedPrefixes { get; set; }

    /// <summary>대표망 순서(네트워크 id, 한 줄에 하나)와 확인 대상.</summary>
    public string PrimaryOrder { get; set; } = string.Empty;

    public string PrimaryProbe { get; set; } = string.Empty;

    public IReadOnlyList<string> NetworkIds => [.. Draft.Networks.Select(n => n.Network.Id)];

    public void NewRule()
    {
        _ruleBefore = null;
        Rule.Load(null);
        EditingRule = true;
        Errors = [];
    }

    public void EditRule(string name)
    {
        _ruleBefore = Draft.Rules.Select(r => r.Rule).FirstOrDefault(r => r.Name == name);
        Rule.Load(_ruleBefore);
        EditingRule = _ruleBefore is not null;
        Errors = [];
    }

    /// <summary>규칙 칸을 검사해 저장한다. 편집 칸에 없는 값(VPN 중 허용, 도메인 경로, 확인 대상)은 원래 규칙의 값을 지킨다.</summary>
    public bool SaveRule()
    {
        var rule = Rule.Build(NetworkIds);
        if (rule is null)
        {
            Errors = Rule.Errors;
            return false;
        }

        if (_ruleBefore is { } before)
        {
            rule = rule with { AllowOutsideVpn = before.AllowOutsideVpn, DomainRoutes = before.DomainRoutes, Probe = before.Probe };
        }

        return Done(Draft.SaveRule(rule, Rule.OriginalName), () => EditingRule = false);
    }

    public bool RemoveRule(string name) => Done(Draft.RemoveRule(name), () => EditingRule = EditingRule && Rule.OriginalName != name);

    public void CancelRule()
    {
        EditingRule = false;
        Errors = [];
    }

    public void NewNetwork()
    {
        _networkBefore = null;
        Network.Load(null);
        EditingNetwork = true;
        Errors = [];
    }

    public void EditNetwork(string id)
    {
        _networkBefore = Draft.Networks.Select(n => n.Network).FirstOrDefault(n => n.Id == id);
        Network.Load(_networkBefore);
        EditingNetwork = _networkBefore is not null;
        Errors = [];
    }

    /// <summary>네트워크 칸을 검사해 저장한다. 편집 칸에 없는 값(DNS 서버, 어댑터 MAC·설명)은 원래 값을 지킨다.</summary>
    public bool SaveNetwork()
    {
        var network = Network.Build();
        if (network is null)
        {
            Errors = Network.Errors;
            return false;
        }

        if (_networkBefore is { } before)
        {
            network = network with
            {
                Dns = before.Dns,
                Match = network.Match with { AdapterMac = before.Match.AdapterMac, AdapterDescription = before.Match.AdapterDescription },
            };
        }

        var originalId = Network.OriginalId;
        if (!Done(Draft.SaveNetwork(network, originalId), () => EditingNetwork = false))
        {
            return false;
        }

        // id를 바꾸면 대표망 순서도 따라 바꾼다(규칙의 망 id는 저장 검사가 알려 준다).
        if (originalId is not null && originalId != network.Id)
        {
            Draft.SetPrimary(Draft.Primary with { Order = [.. Draft.Primary.Order.Select(o => o == originalId ? network.Id : o)] });
            LoadPrimary();
        }

        return true;
    }

    public bool RemoveNetwork(string id)
    {
        var ok = Done(Draft.RemoveNetwork(id), () => EditingNetwork = EditingNetwork && Network.OriginalId != id);
        LoadPrimary();
        return ok;
    }

    public void CancelNetwork()
    {
        EditingNetwork = false;
        Errors = [];
    }

    public bool SavePrimary()
    {
        var order = Lines(PrimaryOrder);
        var unknown = order.Where(o => !NetworkIds.Contains(o)).ToList();
        if (unknown.Count > 0)
        {
            Errors = [$"대표망 순서에 없는 네트워크 id가 있습니다: {string.Join(", ", unknown)}"];
            return false;
        }

        var probe = PrimaryProbe.Trim();
        return Done(Draft.SetPrimary(Draft.Primary with { Order = order, Probe = probe.Length == 0 ? new PrimarySettings().Probe : probe }), LoadPrimary);
    }

    /// <summary>지금 화면 값으로 만든 정책 본문(배포 준비에 넘길 내용).</summary>
    public PolicyDocument Document() => Session.Build() with
    {
        Locks = new PolicyLocks { AllowLocalRules = AllowLocalRules, AllowPause = AllowPause, AllowUnmanage = AllowUnmanage },
        Protected = new ProtectedAdditions { Apps = Lines(ProtectedApps), Domains = Lines(ProtectedDomains), Prefixes = Lines(ProtectedPrefixes) },
    };

    /// <summary>마지막 배포본과 비교한 요약(PC 관리자 화면의 서명 전 확인과 같은 문장).</summary>
    public IReadOnlyList<string> Summary() => PolicyComparer.Describe(Session.Previous, Document());

    /// <summary>설정 검사 결과와 읽을 수 없는 보호 대역.</summary>
    public IReadOnlyList<Issue> Issues()
    {
        var document = Document();
        var issues = ConfigValidator.Validate(document.Settings).ToList();
        foreach (var text in document.Protected.Prefixes.Where(p => !IpPrefix.TryParse(p, out _)))
        {
            issues.Add(Issue.Error(IssueCode.InvalidValue, "보호 대역", $"\"{text}\"를 대역으로 읽을 수 없습니다. 10.0.0.0/8 같은 CIDR로 적으세요."));
        }

        return issues;
    }

    public bool HasErrors => Issues().Any(i => i.Severity == IssueSeverity.Error);

    internal static List<string> Lines(string? text) =>
        [.. (text ?? string.Empty).Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];

    private static string Join(IEnumerable<string> lines) => string.Join(Environment.NewLine, lines);

    private void LoadPrimary()
    {
        PrimaryOrder = Join(Draft.Primary.Order);
        PrimaryProbe = Draft.Primary.Probe;
    }

    private bool Done(string? error, Action then)
    {
        if (error is not null)
        {
            Errors = [error];
            return false;
        }

        Errors = [];
        then();
        return true;
    }
}
