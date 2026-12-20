using System.Net;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;

namespace NetSteer.App.Core;

/// <summary>규칙 편집 폼. 화면은 글자 그대로 묶고, Build가 검사해 규칙을 만든다.</summary>
public sealed class RuleEditor : ObservableObject
{
    private string _name = "";
    private RuleType _type = RuleType.Destination;
    private string _targets = "";
    private RuleAction _action = RuleAction.Route;
    private string _use = "";
    private string _fallback = "";
    private WhenDown _whenDown = WhenDown.Primary;
    private string _except = "";
    private bool _enabled = true;
    private IReadOnlyList<string> _errors = [];

    /// <summary>고치는 중인 규칙의 원래 이름. 새 규칙이면 null.</summary>
    public string? OriginalName { get; private set; }

    public string Name { get => _name; set => Set(ref _name, value ?? ""); }

    public RuleType Type { get => _type; set => Set(ref _type, value); }

    /// <summary>한 줄에 하나: 대역(10.30.0.0/16), 도메인(domain:corp.example), 앱 경로.</summary>
    public string Targets { get => _targets; set => Set(ref _targets, value ?? ""); }

    public RuleAction Action { get => _action; set => Set(ref _action, value); }

    public string Use { get => _use; set => Set(ref _use, value ?? ""); }

    public string Fallback { get => _fallback; set => Set(ref _fallback, value ?? ""); }

    public WhenDown WhenDown { get => _whenDown; set => Set(ref _whenDown, value); }

    /// <summary>앱 규칙의 예외 대역. 한 줄에 하나.</summary>
    public string Except { get => _except; set => Set(ref _except, value ?? ""); }

    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }

    public IReadOnlyList<string> Errors { get => _errors; private set => Set(ref _errors, value); }

    public void Load(Rule? rule)
    {
        OriginalName = rule?.Name;
        Name = rule?.Name ?? "";
        Type = rule?.Type ?? RuleType.Destination;
        Targets = string.Join(Environment.NewLine, rule?.Targets ?? []);
        Action = rule?.Action ?? RuleAction.Route;
        Use = rule?.Use ?? "";
        Fallback = rule?.Fallback ?? "";
        WhenDown = rule?.WhenDown ?? WhenDown.Primary;
        Except = string.Join(Environment.NewLine, (rule?.Except ?? []).Select(p => p.ToString()));
        Enabled = rule?.Enabled ?? true;
        Errors = [];
    }

    /// <summary>검사를 통과하면 규칙, 아니면 null과 Errors.</summary>
    public Rule? Build(IEnumerable<string> networkIds)
    {
        var errors = new List<string>();
        var except = new List<IpPrefix>();
        foreach (var line in Lines(Except))
        {
            if (IpPrefix.TryParse(line, out var prefix))
            {
                except.Add(prefix);
            }
            else
            {
                errors.Add($"예외 대역 '{line}'을 읽지 못했습니다.");
            }
        }

        var rule = new Rule
        {
            Name = Name.Trim(),
            Type = Type,
            Targets = Lines(Targets),
            Action = Action,
            Use = Use,
            Fallback = string.IsNullOrWhiteSpace(Fallback) ? null : Fallback,
            WhenDown = WhenDown,
            Except = except,
            Enabled = Enabled,
        };
        errors.InsertRange(0, RuleChecks.CheckRule(rule, networkIds));
        Errors = errors;
        return errors.Count == 0 ? rule : null;
    }

    internal static List<string> Lines(string text) =>
        [.. text.Split(['\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
}

/// <summary>네트워크 편집 폼. 지금 붙어 있는 어댑터 중 어느 것과 일치하는지 바로 보여 준다.</summary>
public sealed class NetworkEditor : ObservableObject
{
    private string _id = "";
    private string _name = "";
    private NetworkKind _kind = NetworkKind.Wired;
    private bool _readOnly;
    private bool _rangesOnly;
    private string _ssid = "";
    private string _ranges = "";
    private string _gateway = "";
    private string _gatewayMac = "";
    private string _adapterId = "";
    private string _dnsSuffix = "";
    private MatchTrust _trust = MatchTrust.None;
    private IReadOnlyList<string> _errors = [];
    private IReadOnlyList<AdapterState> _adapters = [];
    private IReadOnlyList<AdapterState> _matching = [];

    public string? OriginalId { get; private set; }

    public string Id { get => _id; set => Changed(ref _id, value ?? ""); }

    public string Name { get => _name; set => Changed(ref _name, value ?? ""); }

    public NetworkKind Kind { get => _kind; set => Changed(ref _kind, value); }

    public bool ReadOnly { get => _readOnly; set => Changed(ref _readOnly, value); }

    /// <summary>대역 규칙이 보낸 대역만 쓰고 대표망은 되지 않는 망(2단계).</summary>
    public bool RangesOnly { get => _rangesOnly; set => Changed(ref _rangesOnly, value); }

    public string Ssid { get => _ssid; set => Changed(ref _ssid, value ?? ""); }

    /// <summary>한 줄에 하나.</summary>
    public string IpRanges { get => _ranges; set => Changed(ref _ranges, value ?? ""); }

    public string Gateway { get => _gateway; set => Changed(ref _gateway, value ?? ""); }

    public string GatewayMac { get => _gatewayMac; set => Changed(ref _gatewayMac, value ?? ""); }

    public string AdapterId { get => _adapterId; set => Changed(ref _adapterId, value ?? ""); }

    public string DnsSuffix { get => _dnsSuffix; set => Changed(ref _dnsSuffix, value ?? ""); }

    public MatchTrust Trust { get => _trust; set => Changed(ref _trust, value); }

    /// <summary>강한 식별(도메인 인증 또는 게이트웨이 MAC)이 없으면 사내 규칙의 출구로 쓰지 않는다.</summary>
    public bool WeakIdentification => Trust == MatchTrust.None;

    public IReadOnlyList<string> Errors { get => _errors; private set => Set(ref _errors, value); }

    /// <summary>화면이 서비스 상태에서 넣어 준다. 바뀌면 일치 여부를 다시 본다.</summary>
    public IReadOnlyList<AdapterState> Adapters
    {
        get => _adapters;
        set
        {
            Set(ref _adapters, value ?? []);
            Refresh();
        }
    }

    /// <summary>지금 이 조건과 일치하는 어댑터(실시간 표시).</summary>
    public IReadOnlyList<AdapterState> Matching { get => _matching; private set => Set(ref _matching, value); }

    public void Load(NetworkProfile? network)
    {
        OriginalId = network?.Id;
        _id = network?.Id ?? "";
        _name = network?.Name ?? "";
        _kind = network?.Kind ?? NetworkKind.Wired;
        _readOnly = network?.ReadOnly ?? false;
        _rangesOnly = network?.RangesOnly ?? false;
        _ssid = network?.Match.Ssid ?? "";
        _ranges = string.Join(Environment.NewLine, (network?.Match.IpRange ?? []).Select(p => p.ToString()));
        _gateway = network?.Match.Gateway?.ToString() ?? "";
        _gatewayMac = network?.Match.GatewayMac ?? "";
        _adapterId = network?.Match.AdapterId ?? "";
        _dnsSuffix = network?.Match.DnsSuffix ?? "";
        _trust = network?.Match.Trust ?? MatchTrust.None;
        Errors = [];
        Raise(string.Empty);
        Refresh();
    }

    public NetworkProfile? Build()
    {
        var (network, errors) = TryBuild();
        Errors = errors;
        return errors.Count == 0 ? network : null;
    }

    private (NetworkProfile Network, List<string> Errors) TryBuild()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Id) || Id.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
        {
            errors.Add("ID는 영문, 숫자, -, _로만 넣어 주세요.");
        }

        if (string.IsNullOrWhiteSpace(Name))
        {
            errors.Add("이름을 넣어 주세요.");
        }

        var ranges = new List<IpPrefix>();
        foreach (var line in RuleEditor.Lines(IpRanges))
        {
            if (RuleChecks.CheckTarget(RuleType.Destination, line) is { } error)
            {
                errors.Add($"{line}: {error}");
            }
            else
            {
                ranges.Add(IpPrefix.Parse(line));
            }
        }

        IPAddress? gateway = null;
        if (!string.IsNullOrWhiteSpace(Gateway) && !IPAddress.TryParse(Gateway.Trim(), out gateway))
        {
            errors.Add($"게이트웨이 '{Gateway}'를 IP 주소로 읽지 못했습니다.");
        }

        if (Trust == MatchTrust.GatewayMac && string.IsNullOrWhiteSpace(GatewayMac))
        {
            errors.Add("게이트웨이 MAC으로 식별하려면 MAC 주소를 넣어 주세요.");
        }

        var network = new NetworkProfile
        {
            Id = Id.Trim(),
            Name = Name.Trim(),
            Kind = Kind,
            ReadOnly = ReadOnly,
            RangesOnly = RangesOnly,
            Match = new NetworkMatch
            {
                AdapterId = Blank(AdapterId),
                Ssid = Blank(Ssid),
                IpRange = ranges,
                Gateway = gateway,
                GatewayMac = Blank(GatewayMac),
                DnsSuffix = Blank(DnsSuffix),
                Trust = Trust,
            },
        };
        return (network, errors);
    }

    private void Changed<T>(ref T field, T value, [System.Runtime.CompilerServices.CallerMemberName] string? name = null)
    {
        if (Set(ref field, value, name))
        {
            if (name == nameof(Trust))
            {
                Raise(nameof(WeakIdentification));
            }

            Refresh();
        }
    }

    private void Refresh()
    {
        // 아직 틀린 칸이 있어도 읽힌 조건만으로 일치 여부를 보여 준다.
        var (network, _) = TryBuild();
        Matching = NetworksViewModel.MatchingAdapters(network with { Id = string.IsNullOrWhiteSpace(network.Id) ? "editing" : network.Id }, _adapters);
    }

    private static string? Blank(string text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();
}
