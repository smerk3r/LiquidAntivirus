using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using LiquidAntivirus.Models;

namespace LiquidAntivirus.Engine;

/// <summary>
/// Conservative first-stage scanner. It performs SHA-256 hashing and heuristic
/// source inspection. Heuristic matches are indicators, not proof of infection.
/// It never executes scanned files.
/// </summary>
public sealed class ScanEngine
{
    private static readonly string[] TextExtensions =
    [
        ".js", ".jsx", ".ts", ".tsx", ".py", ".ps1", ".psm1", ".bat", ".cmd",
        ".vbs", ".vbe", ".hta", ".html", ".htm", ".php", ".rb", ".pl", ".sh",
        ".cs", ".java", ".cpp", ".c", ".h", ".go", ".rs", ".json", ".xml",
        ".yml", ".yaml", ".toml", ".ini", ".reg"
    ];

    private static readonly (string Pattern, string Category, string Severity, string Description)[] Rules =
    [
        (@"(?i)Invoke-Expression\\s+.*(DownloadString|WebClient)", "PowerShell download-and-execute", "High", "Скрипт загружает содержимое из сети и передаёт его на выполнение."),
        (@"(?i)(FromBase64String|base64\\s+-d).{0,180}(Invoke-Expression|iex|powershell)", "Encoded command execution", "High", "Закодированные данные могут быть преобразованы и запущены как команда."),
        (@"(?i)WScript\\.Shell.{0,200}Run\\s*\\(", "Script process launch", "Medium", "Скрипт запускает внешнюю программу через WScript."),
        (@"(?i)Add-MpPreference\\s+-Exclusion(Path|Process)", "Defender exclusion change", "High", "Код пытается добавить исключение в Microsoft Defender."),
        (@"(?i)Set-MpPreference.{0,100}DisableRealtimeMonitoring\\s+\\$true", "Defender protection change", "High", "Обнаружена команда отключения защиты Microsoft Defender."),
        (@"(?i)VirtualAlloc|WriteProcessMemory|CreateRemoteThread", "Process memory manipulation", "Medium", "Используются API, которые могут встречаться в инжекторах и вредоносных программах."),
        (@"(?i)https?://[^\\s""']+.{0,120}(download|payload|\\.exe)", "Suspicious download reference", "Low", "Найдена ссылка, похожая на загрузку исполняемого содержимого."),
        (@"(?i)eval\\s*\\(\\s*(atob|unescape|decodeURIComponent)", "Obfuscated script execution", "Medium", "Код выполняет динамически декодируемую строку.")
    ];

    public async Task<IReadOnlyList<ScanFinding>> ScanAsync(
        IEnumerable<string> paths, IProgress<ScanProgress>? progress, CancellationToken token)
    {
        var findings = new List<ScanFinding>();
        var allFiles = ExpandPaths(paths, token).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        int done = 0;
        foreach (var file in allFiles)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var info = new FileInfo(file);
                if (!info.Exists || info.Length > 100 * 1024 * 1024) { done++; continue; }
                string hash = await HashAsync(file, token);
                if (TextExtensions.Contains(info.Extension, StringComparer.OrdinalIgnoreCase))
                    findings.AddRange(await InspectTextAsync(file, hash, token));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       InvalidDataException or NotSupportedException) { }
            done++;
            progress?.Report(new ScanProgress(done, allFiles.Count, file));
        }
        return findings;
    }

    private static IEnumerable<string> ExpandPaths(IEnumerable<string> paths, CancellationToken token)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var path in paths)
        {
            token.ThrowIfCancellationRequested();
            if (File.Exists(path)) { yield return path; continue; }
            if (!Directory.Exists(path)) continue;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(path, "*", options); }
            catch { continue; }
            foreach (var file in files) { token.ThrowIfCancellationRequested(); yield return file; }
        }
    }

    private static async Task<string> HashAsync(string path, CancellationToken token)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var hash = await SHA256.HashDataAsync(stream, token);
        return Convert.ToHexString(hash);
    }

    private static async Task<IEnumerable<ScanFinding>> InspectTextAsync(string path, string hash, CancellationToken token)
    {
        var results = new List<ScanFinding>();
        string text;
        try
        {
            var bytes = await File.ReadAllBytesAsync(path, token);
            if (bytes.Length > 2_000_000 || bytes.Any(b => b == 0)) return results;
            text = Encoding.UTF8.GetString(bytes);
        }
        catch { return results; }

        var lines = text.Split('\\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length > 2000) line = line[..2000];
            foreach (var rule in Rules)
            {
                if (!Regex.IsMatch(line, rule.Pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)))
                    continue;
                results.Add(new ScanFinding(path, rule.Category, rule.Severity, rule.Description,
                    i + 1, line, hash));
            }
        }
        return results;
    }
}

public sealed record ScanProgress(int Completed, int Total, string CurrentFile);
