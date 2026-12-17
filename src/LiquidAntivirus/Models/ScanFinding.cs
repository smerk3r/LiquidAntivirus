namespace LiquidAntivirus.Models;
public sealed record ScanFinding(
    string FilePath,
    string Category,
    string Severity,
    string Description,
    int? LineNumber,
    string? Evidence,
    string Sha256);
