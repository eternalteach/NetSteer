using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using NetSteer.App.Core;
using NetSteer.Core.Host;

namespace NetSteer.App;

/// <summary>네트워크 화면. 설정 창과 정책 편집 창이 같이 쓴다(DataContext는 ISettingsEditor).</summary>
public partial class NetworksView : UserControl
{
    public NetworksView() => InitializeComponent();

    private ISettingsEditor? Editor => DataContext as ISettingsEditor;

    private void OnNetworkSelected(object sender, SelectionChangedEventArgs e) => Editor?.EditNetwork(NetworkList.SelectedItem as NetworkRow);

    private void OnNetworkFromAdapter(object sender, RoutedEventArgs e)
    {
        if (AdapterList.SelectedItem is AdapterState adapter)
        {
            Editor?.NetworkFromAdapter(adapter);
        }
    }

    private void OnSaveNetwork(object sender, RoutedEventArgs e) => Editor?.SaveNetwork();

    private void OnRemoveNetwork(object sender, RoutedEventArgs e)
    {
        if (Editor is { NetworkEditor.OriginalId: { } id } editor)
        {
            editor.RemoveNetwork(id);
        }
    }

    private void OnNewNetwork(object sender, RoutedEventArgs e) => Editor?.EditNetwork(null);
}

/// <summary>규칙 화면.</summary>
public partial class RulesView : UserControl
{
    public RulesView() => InitializeComponent();

    private ISettingsEditor? Editor => DataContext as ISettingsEditor;

    private void OnRuleSelected(object sender, SelectionChangedEventArgs e) => Editor?.EditRule(RuleList.SelectedItem as RuleRow);

    private void OnSaveRule(object sender, RoutedEventArgs e) => Editor?.SaveRule();

    private void OnRemoveRule(object sender, RoutedEventArgs e)
    {
        if (Editor is { RuleEditor.OriginalName: { } name } editor)
        {
            editor.RemoveRule(name);
        }
    }

    private void OnNewRule(object sender, RoutedEventArgs e) => Editor?.EditRule(null);

    private void OnPickApp(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Filter = "프로그램 (*.exe)|*.exe", Title = "규칙에 넣을 앱" };
        if (Editor is { } editor && dialog.ShowDialog(Window.GetWindow(this)) == true)
        {
            var form = editor.RuleEditor;
            form.Type = NetSteer.Core.Configuration.RuleType.App;
            form.Targets = string.IsNullOrWhiteSpace(form.Targets) ? dialog.FileName : form.Targets + Environment.NewLine + dialog.FileName;
        }
    }
}

/// <summary>대표망 화면.</summary>
public partial class PrimaryView : UserControl
{
    public PrimaryView() => InitializeComponent();

    private ISettingsEditor? Editor => DataContext as ISettingsEditor;

    private void OnMoveUp(object sender, RoutedEventArgs e) => Move(-1);

    private void OnMoveDown(object sender, RoutedEventArgs e) => Move(1);

    private void Move(int by)
    {
        if (OrderList.SelectedItem is string id && Editor is { } editor && editor.Primary.Move(id, by))
        {
            OrderList.SelectedItem = id;
        }
    }

    private void OnSetCheck(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(FailuresBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var failures))
        {
            MessageBox.Show(Window.GetWindow(this), "실패 횟수는 1에서 10 사이 숫자로 넣어 주세요.", "NetSteer", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        Editor?.Primary.SetCheck(ProbeBox.Text, failures);
    }
}
