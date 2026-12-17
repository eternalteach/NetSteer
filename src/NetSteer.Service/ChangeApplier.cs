using NetSteer.Core.Planning;
using NetSteer.Platform;

namespace NetSteer.Service;

/// <summary>변경 하나를 Windows에 쓰고, 되돌리는 방법을 돌려준다.</summary>
internal sealed class ChangeApplier(PlatformServices platform)
{
    public IEnumerable<UndoStep> Apply(Change change) => change.Item switch
    {
        RouteItem route => ApplyRoute(change.Kind, route, change.Previous as RouteItem),
        MetricItem metric => [ApplyMetric(change.Kind, metric)],
        NrptItem nrpt => [ApplyNrpt(change.Kind, nrpt, change.Previous as NrptItem)],
        FirewallItem fw => [ApplyFirewall(change.Kind, fw, change.Previous as FirewallItem)],
        _ => throw new NotSupportedException($"모르는 항목: {change.Item.GetType().Name}"),
    };

    public void Undo(UndoStep step)
    {
        switch (step.Kind)
        {
            case UndoKind.RemoveRoute:
                platform.Routes.Remove(step.Route!);
                break;
            case UndoKind.AddRoute:
                platform.Routes.Add(step.Route!);
                break;
            case UndoKind.RestoreMetric:
                RestoreMetric(step.Metric!);
                break;
            case UndoKind.UpsertNrpt:
                platform.Nrpt.Upsert(step.Nrpt!);
                break;
            case UndoKind.RemoveNrpt:
                platform.Nrpt.Remove(step.Nrpt!.Namespace);
                break;
            case UndoKind.UpsertFirewall:
                platform.Firewall.Upsert(step.Firewall!);
                break;
            case UndoKind.RemoveFirewall:
                platform.Firewall.Remove(step.Firewall!.Name);
                break;
            default:
                throw new NotSupportedException($"모르는 되돌리기: {step.Kind}");
        }
    }

    public void RestoreMetric(MetricSnapshot snapshot)
    {
        if (snapshot.Automatic)
        {
            platform.Metrics.RestoreAutomatic(snapshot.AdapterId, snapshot.Family);
        }
        else
        {
            platform.Metrics.Pin(snapshot.AdapterId, snapshot.Family, snapshot.Metric);
        }
    }

    private List<UndoStep> ApplyRoute(ChangeKind kind, RouteItem route, RouteItem? previous)
    {
        var undo = new List<UndoStep>();
        if (kind is ChangeKind.Update or ChangeKind.Remove)
        {
            platform.Routes.Remove(previous!);
            undo.Add(new UndoStep(UndoKind.AddRoute) { Route = previous });
        }

        if (kind is ChangeKind.Add or ChangeKind.Update)
        {
            platform.Routes.Add(route);
            undo.Add(new UndoStep(UndoKind.RemoveRoute) { Route = route });
        }

        return undo;
    }

    private UndoStep ApplyMetric(ChangeKind kind, MetricItem metric)
    {
        var before = platform.Metrics.Read(metric.AdapterId, metric.Family);
        if (kind == ChangeKind.RestoreAutomatic)
        {
            platform.Metrics.RestoreAutomatic(metric.AdapterId, metric.Family);
        }
        else
        {
            platform.Metrics.Pin(metric.AdapterId, metric.Family, metric.Metric);
        }

        return new UndoStep(UndoKind.RestoreMetric)
        {
            Metric = new MetricSnapshot(metric.AdapterId, metric.Family, before.Metric, before.Automatic),
        };
    }

    private UndoStep ApplyNrpt(ChangeKind kind, NrptItem item, NrptItem? previous)
    {
        if (kind == ChangeKind.Remove)
        {
            platform.Nrpt.Remove(item.Namespace);
            return new UndoStep(UndoKind.UpsertNrpt) { Nrpt = previous };
        }

        platform.Nrpt.Upsert(item);
        return kind == ChangeKind.Add
            ? new UndoStep(UndoKind.RemoveNrpt) { Nrpt = item }
            : new UndoStep(UndoKind.UpsertNrpt) { Nrpt = previous };
    }

    private UndoStep ApplyFirewall(ChangeKind kind, FirewallItem item, FirewallItem? previous)
    {
        if (kind == ChangeKind.Remove)
        {
            platform.Firewall.Remove(item.Name);
            return new UndoStep(UndoKind.UpsertFirewall) { Firewall = previous };
        }

        platform.Firewall.Upsert(item);
        return kind == ChangeKind.Add
            ? new UndoStep(UndoKind.RemoveFirewall) { Firewall = item }
            : new UndoStep(UndoKind.UpsertFirewall) { Firewall = previous };
    }
}
