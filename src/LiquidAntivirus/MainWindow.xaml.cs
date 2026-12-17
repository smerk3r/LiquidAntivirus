using System.Collections.ObjectModel;
using System.Windows;
using Microsoft.Win32;
using LiquidAntivirus.Engine;
using LiquidAntivirus.Models;

namespace LiquidAntivirus;

public partial class MainWindow : Window
{
    private readonly List<string> _targets = [];
    private readonly ObservableCollection<ScanFinding> _findings = [];
    private readonly ScanEngine _scanner = new();
    private readonly QuarantineService _quarantine = new();
    private readonly LocalAiExplainer _explainer = new();
    private CancellationTokenSource? _scanCts;

    public MainWindow()
    {
        InitializeComponent();
        FindingsGrid.ItemsSource = _findings;
    }

    private void AddFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Multiselect = true, Title = "Выберите файлы для проверки" };
        if (dialog.ShowDialog() == true) { _targets.AddRange(dialog.FileNames); UpdateSelection(); }
    }

    private void AddFolder_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new System.Windows.Forms.FolderBrowserDialog { Description = "Выберите папку для полной проверки" };
        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK) { _targets.Add(dialog.SelectedPath); UpdateSelection(); }
    }

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        _targets.Clear(); _findings.Clear(); UpdateSelection();
        ExplanationText.Text = "Добавьте файлы или папки и запустите проверку.";
        FilePathText.Text = "Нет выбранного файла";
    }

    private void UpdateSelection() =>
        SelectionText.Text = _targets.Count == 0 ? "Добавьте файлы или папки для сканирования" : $"Выбрано объектов: {_targets.Count}";

    private async void Scan_Click(object sender, RoutedEventArgs e)
    {
        if (_targets.Count == 0) { MessageBox.Show("Сначала добавьте файл или папку."); return; }
        _findings.Clear(); ScanProgress.Value = 0; ScanButton.IsEnabled = false;
        _scanCts = new CancellationTokenSource();
        StatusText.Text = "Сканирование…";
        var progress = new Progress<ScanProgress>(p =>
        {
            ScanProgress.Value = p.Total == 0 ? 0 : p.Completed * 100.0 / p.Total;
            StatusText.Text = $"{p.Completed:N0} / {p.Total:N0} • {Path.GetFileName(p.CurrentFile)}";
        });
        try
        {
            var results = await _scanner.ScanAsync(_targets, progress, _scanCts.Token);
            foreach (var result in results) _findings.Add(result);
            StatusText.Text = $"Завершено. Проверено файлов: {ScanProgress.Value:0}% • Индикаторов: {_findings.Count}";
            if (_findings.Count == 0)
                ExplanationText.Text = "Эвристических индикаторов не найдено. Это не гарантирует безопасность: данный выпуск не включает облачную репутацию, сигнатурную базу или поведенческий мониторинг.";
        }
        catch (OperationCanceledException) { StatusText.Text = "Проверка отменена."; }
        catch (Exception ex) { StatusText.Text = "Ошибка сканирования: " + ex.Message; }
        finally { ScanButton.IsEnabled = true; _scanCts.Dispose(); _scanCts = null; }
    }

    private void FindingsGrid_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not ScanFinding finding) return;
        FilePathText.Text = finding.FilePath + (finding.LineNumber is null ? "" : $"\nСтрока: {finding.LineNumber}");
        ExplanationText.Text = _explainer.Explain(finding) + "\n\nФрагмент:\n" + finding.Evidence;
    }

    private async void Quarantine_Click(object sender, RoutedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not ScanFinding finding)
        { MessageBox.Show("Выберите найденный файл."); return; }
        if (MessageBox.Show($"Переместить файл в карантин?\n\n{finding.FilePath}\n\nДействие обратимо только вручную из папки карантина.",
            "Подтверждение карантина", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        try
        {
            var stored = await _quarantine.QuarantineAsync(finding.FilePath);
            MessageBox.Show("Файл перемещён в карантин:\n" + stored);
            _findings.Remove(finding);
        }
        catch (Exception ex) { MessageBox.Show("Не удалось поместить файл в карантин: " + ex.Message); }
    }
}
