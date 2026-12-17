using System.Text.Json;

namespace LiquidAntivirus.Engine;

public sealed class QuarantineService
{
    private readonly string _root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "LiquidAntivirus", "Quarantine");

    public async Task<string> QuarantineAsync(string sourcePath, CancellationToken token = default)
    {
        if (!File.Exists(sourcePath)) throw new FileNotFoundException("Файл не найден.", sourcePath);
        Directory.CreateDirectory(_root);
        string id = $"{DateTime.UtcNow:yyyyMMddHHmmssfff}_{Guid.NewGuid():N}";
        string destination = Path.Combine(_root, id + ".quarantined");
        string metadata = Path.Combine(_root, id + ".json");
        // Move only after explicit user action; no automatic deletion.
        File.Move(sourcePath, destination);
        await File.WriteAllTextAsync(metadata, JsonSerializer.Serialize(new
        {
            OriginalPath = sourcePath, StoredFile = destination, DateUtc = DateTime.UtcNow
        }, new JsonSerializerOptions { WriteIndented = true }), token);
        return destination;
    }
}
