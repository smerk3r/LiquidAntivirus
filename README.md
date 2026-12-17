# Liquid Antivirus

Windows desktop prototype focused on transparent file and source-code scanning.

## Current implementation
- WPF desktop UI for Windows 10/11.
- Recursive folder and selected-file scanning; skips reparse points to avoid junction/symlink loops.
- SHA-256 hashes for scanned files.
- Heuristic source-code rules with exact path and line reporting.
- Offline rule-based explanations (not a generative AI model).
- User-confirmed quarantine move with JSON metadata.
- GitHub Actions workflow publishes a self-contained Windows x64 build artifact.

## Important limitations
This is an early prototype, **not a complete antivirus and not a replacement for Microsoft Defender**. It does not yet include a maintained malware signature database, cloud reputation, archive unpacking, PE static analysis, sandboxing, kernel/real-time protection, or a true local LLM. A heuristic match can be a false positive; absence of matches does not prove a file is safe. Scanned files are never executed.

## Build
Requires Windows and .NET 10 SDK:
```powershell
dotnet restore LiquidAntivirus.sln
dotnet build LiquidAntivirus.sln -c Release
dotnet publish src/LiquidAntivirus/LiquidAntivirus.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

## Safe use
Keep Microsoft Defender enabled. Review findings before moving anything to quarantine. Do not scan Windows system folders with experimental tools unless you understand the consequences.
