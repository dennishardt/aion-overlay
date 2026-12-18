# Veröffentlicht die Version aus aion2_overlay.py als GitHub-Release.
# Aufruf:  .\release.ps1 "Was ist neu (erscheint im Update-Dialog)"
param([Parameter(Mandatory = $true)][string]$Notes)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$m = Select-String -Path aion2_overlay.py -Pattern '^APP_VERSION = "(.+)"'
if (-not $m) { throw "APP_VERSION nicht gefunden" }
$tag = "v" + $m.Matches[0].Groups[1].Value

if (git status --porcelain) { throw "Es gibt noch nicht committete Änderungen." }
if (git tag -l $tag) { throw "Tag $tag existiert schon – APP_VERSION erhöhen." }

git push origin HEAD
git tag -a $tag -m $Notes
git push origin $tag
Write-Host "Tag $tag gepusht. GitHub baut jetzt die .exe:"
Write-Host "https://github.com/dennishardt/aion-overlay/actions"
