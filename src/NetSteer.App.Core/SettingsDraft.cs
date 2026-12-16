using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Service.Pipe;

namespace NetSteer.App.Core;

/// <summary>화면에 보이는 규칙 한 줄. Locked면 정책에서 온 것이라 고칠 수 없다(자물쇠).</summary>
public sealed record RuleRow(Rule Rule, bool Locked);

/// <summary>화면에 보이는 네트워크 한 줄.</summary>
public sealed record NetworkRow(NetworkProfile Network, bool Locked)
{
    /// <summary>도메인 인증이나 게이트웨이 MAC 없이 알아보는 망. 사내 규칙의 출구로 쓰이지 않는다.</summary>
    public bool WeakIdentification => Network.Match.Trust == MatchTrust.None;
}

/// <summary>
/// 저장 전까지 고치는 설정 사본. 단독 모드는 PC 설정 전체를, 관리 모드는 로컬 층만 고친다.
/// 관리 모드에서 네트워크와 정책 규칙은 자물쇠로 잠기고, 정책이 로컬 규칙을 허용할 때만 규칙을 더할 수 있다.
/// </summary>
public sealed class SettingsDraft
{
    private NetSteerConfig _config = new();
    private LocalLayer _local = new();
    private NetSteerConfig _effective = new();
    private HashSet<string> _locked = new(StringComparer.Ordinal);

    public bool Loaded { get; private set; }

    public bool IsManaged { get; private set; }

    public PolicyLocks Locks { get; private set; } = new();

    public bool Dirty { get; private set; }

    public bool CanEditNetworks => !IsManaged;

    public bool CanAddRules => !IsManaged || Locks.AllowLocalRules;

    public bool CanEditPrimary => !IsManaged;

    public IReadOnlyList<NetworkRow> Networks => [.. Shown.Networks.Select(n => new NetworkRow(n, IsManaged))];

    public IReadOnlyList<RuleRow> Rules => IsManaged
        ? [.. _effective.Rules.Where(r => _locked.Contains(r.Name)).Select(r => new RuleRow(r, true)), .. _local.Rules.Select(r => new RuleRow(r, false))]
        : [.. _config.Rules.Select(r => new RuleRow(r, false))];

    public PrimarySettings Primary => Shown.Primary;

    /// <summary>검사와 미리보기에 쓰는 합쳐진 모양(관리 모드는 정책 + 로컬 층).</summary>
    public NetSteerConfig Combined => IsManaged ? _effective with { Rules = [.. Rules.Select(r => r.Rule)] } : _config;

    private NetSteerConfig Shown => IsManaged ? _effective : _config;

    /// <summary>ReadSettings 응답으로 채운다.</summary>
    public void Load(PipeResponse read)
    {
        ArgumentNullException.ThrowIfNull(read);
        var saved = read.Saved ?? throw new InvalidOperationException("서비스가 저장된 설정을 주지 않았습니다.");
        _config = saved.Config;
        _local = saved.Local;
        _effective = read.Settings ?? saved.Config;
        _locked = new HashSet<string>(read.LockedRules, StringComparer.Ordinal);
        IsManaged = saved.Config.Management?.Mode == ManagementMode.Managed;
        Locks = saved.Locks ?? new PolicyLocks();
        Loaded = true;
        Dirty = false;
    }

    /// <summary>설정 하나를 통째로 고친다(정책 편집 모드, 수동 적용 모드). 잠금 없음.</summary>
    public void LoadConfig(NetSteerConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        _config = config;
        _effective = config;
        _local = new LocalLayer();
        _locked = new HashSet<string>(StringComparer.Ordinal);
        IsManaged = false;
        Locks = new PolicyLocks();
        Loaded = true;
        Dirty = false;
    }

    /// <summary>이력 하나를 고칠 사본으로 삼는다("이 시점으로 되돌리기").</summary>
    public void LoadHistory(HistoryRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (IsManaged)
        {
            _local = record.Local ?? throw new InvalidOperationException("이 이력에는 로컬 층이 없습니다.");
        }
        else
        {
            _config = record.Config ?? throw new InvalidOperationException("이 이력에는 PC 설정이 없습니다.");
        }

        Dirty = true;
    }

    public SettingsCandidate Candidate() => IsManaged ? new SettingsCandidate(null, _local) : new SettingsCandidate(_config, null);

    public bool IsLocked(string ruleName) => IsManaged && _locked.Contains(ruleName);

    /// <summary>규칙을 더하거나 바꾼다. 잠긴 규칙이거나 고칠 수 없는 모드면 이유를 돌려준다.</summary>
    public string? SaveRule(Rule rule, string? originalName)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (IsLocked(rule.Name) || (originalName is not null && IsLocked(originalName)))
        {
            return $"'{originalName ?? rule.Name}'은 회사 정책에서 온 규칙이라 고칠 수 없습니다.";
        }

        if (!CanAddRules)
        {
            return "회사 정책이 이 PC에서 규칙을 더하는 것을 허용하지 않습니다.";
        }

        var current = IsManaged ? _local.Rules : _config.Rules;
        if (current.Any(r => r.Name == rule.Name && r.Name != originalName))
        {
            return $"'{rule.Name}' 이름의 규칙이 이미 있습니다.";
        }

        var index = originalName is null ? -1 : current.ToList().FindIndex(r => r.Name == originalName);
        List<Rule> next = [.. current];
        if (index >= 0)
        {
            next[index] = rule;
        }
        else
        {
            next.Add(rule);
        }

        SetRules(next);
        return null;
    }

    public string? RemoveRule(string name)
    {
        if (IsLocked(name))
        {
            return $"'{name}'은 회사 정책에서 온 규칙이라 지울 수 없습니다.";
        }

        SetRules([.. (IsManaged ? _local.Rules : _config.Rules).Where(r => r.Name != name)]);
        return null;
    }

    public string? SaveNetwork(NetworkProfile network, string? originalId)
    {
        ArgumentNullException.ThrowIfNull(network);
        if (!CanEditNetworks)
        {
            return "관리 모드에서는 네트워크를 회사 정책이 정합니다.";
        }

        if (_config.Networks.Any(n => n.Id == network.Id && n.Id != originalId))
        {
            return $"'{network.Id}' id의 네트워크가 이미 있습니다.";
        }

        List<NetworkProfile> next = [.. _config.Networks];
        var index = originalId is null ? -1 : next.FindIndex(n => n.Id == originalId);
        if (index >= 0)
        {
            next[index] = network;
        }
        else
        {
            next.Add(network);
        }

        _config = _config with { Networks = next };
        Dirty = true;
        return null;
    }

    public string? RemoveNetwork(string id)
    {
        if (!CanEditNetworks)
        {
            return "관리 모드에서는 네트워크를 회사 정책이 정합니다.";
        }

        var users = _config.Rules.Where(r => r.Use == id || r.Fallback == id).Select(r => r.Name).ToList();
        if (users.Count > 0)
        {
            return $"규칙 {string.Join(", ", users)}이 이 네트워크를 씁니다. 규칙을 먼저 고치세요.";
        }

        _config = _config with
        {
            Networks = [.. _config.Networks.Where(n => n.Id != id)],
            Primary = _config.Primary with { Order = [.. _config.Primary.Order.Where(o => o != id)] },
        };
        Dirty = true;
        return null;
    }

    public string? SetPrimary(PrimarySettings primary)
    {
        ArgumentNullException.ThrowIfNull(primary);
        if (!CanEditPrimary)
        {
            return "관리 모드에서는 대표망 순서를 회사 정책이 정합니다.";
        }

        _config = _config with { Primary = primary };
        Dirty = true;
        return null;
    }

    private void SetRules(List<Rule> rules)
    {
        if (IsManaged)
        {
            _local = _local with { Rules = rules };
        }
        else
        {
            _config = _config with { Rules = rules };
        }

        Dirty = true;
    }
}
