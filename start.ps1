param([ValidateSet('postgres','sqlite')][string]$Database, [ValidateSet('laboratoire','reelles')][string]$Donnees = 'laboratoire')
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (-not (Test-Path '.venv/Scripts/python.exe')) { python -m venv .venv }
& '.venv/Scripts/python.exe' -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Installation des dépendances impossible.' }
& '.venv/Scripts/python.exe' -m devsec.setup
$options = @('--donnees', $Donnees)
if ($Database) { $options += @('--database', $Database) }
& '.venv/Scripts/python.exe' -m devsec.run @options
