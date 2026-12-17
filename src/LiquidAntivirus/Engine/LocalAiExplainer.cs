using LiquidAntivirus.Models;

namespace LiquidAntivirus.Engine;

/// <summary>
/// Offline explanation layer. This is a rule-based explainer, not a generative
/// model. It deliberately avoids claiming certainty from heuristic matches.
/// A local LLM adapter can be added later without an API key.
/// </summary>
public sealed class LocalAiExplainer
{
    public string Explain(ScanFinding finding)
    {
        string confidence = finding.Severity switch
        {
            "High" => "Серьёзный индикатор: нужна ручная проверка контекста.",
            "Medium" => "Подозрительный приём: он также встречается в легальных программах.",
            _ => "Слабый индикатор: сам по себе не доказывает заражение."
        };
        return $"{finding.Description}\n\nПочему отмечено: {finding.Category}.\n{confidence}\n" +
               $"Путь: {finding.FilePath}\n" +
               (finding.LineNumber is null ? "" : $"Строка: {finding.LineNumber}\n") +
               $"SHA-256: {finding.Sha256}\n\n" +
               "Рекомендация: не запускайте файл, пока не проверите источник и назначение. " +
               "Для подтверждения используйте актуальный антивирусный движок и проверку поведения.";
    }
}
