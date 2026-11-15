<#
.SYNOPSIS
  Start a detached llama-server (llama.cpp b11581, CUDA build from paper1/_assets) for Paper 4 agent episodes.

.DESCRIPTION
  Settings: ctx-size 8192, n-predict 512, parallel 1, seed 20261105, temp 0, top-k 1 (greedy), --jinja (native
  tool calling through the model's chat template), all layers on the GPU (-ngl 99).
  Models are shared with Paper 1 (paper1/_assets/models/gguf, SHA-256 in gguf_sha256.txt there).
  The PID goes to logs/llama_server_<port>.pid; stdout/stderr to logs/llama_server_<port>.out.log / .err.log.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\serve_llama.ps1 -Model qwen3_4b -Port 8090

.NOTES
  Stop:  Stop-Process -Id (Get-Content logs\llama_server_8090.pid)
#>
param(
    [ValidateSet("qwen3_4b", "qwen3_1p7b")] [string]$Model = "qwen3_4b",
    [ValidateSet("cuda", "vulkan", "cpu")] [string]$Backend = "cuda",
    [int]$Port = 8090,
    [int]$Threads = 6,
    [int]$CtxSize = 8192,
    [int]$TimeoutSec = 300
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Assets = Join-Path (Split-Path -Parent $Root) "paper1\_assets"
$Models = @{
    qwen3_4b   = "models\gguf\Qwen3-4B-Instruct-2507-Q4_K_M.gguf"
    qwen3_1p7b = "models\gguf\Qwen3-1.7B-Q4_K_M.gguf"
}
$Exe = Join-Path $Assets "tools\llama-$Backend\llama-server.exe"
$Gguf = Join-Path $Assets $Models[$Model]
if (-not (Test-Path $Exe)) { throw "llama-server not found: $Exe" }
if (-not (Test-Path $Gguf)) { throw "GGUF not found: $Gguf" }

try {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 3
    throw "Port $Port already serves a llama-server (status=$($h.status)); stop it first."
} catch [System.Net.WebException] { } catch { if ($_.Exception.Message -like "Port*") { throw } }

$ArgList = @(
    "--model", "`"$Gguf`"",
    "--host", "127.0.0.1",
    "--port", "$Port",
    "--ctx-size", "$CtxSize",
    "--n-predict", "512",
    "--parallel", "1",
    "--threads", "$Threads",
    "--seed", "20261105",
    "--temp", "0",
    "--top-k", "1",
    "--jinja"
)
if ($Backend -ne "cpu") { $ArgList += @("-ngl", "99") }

$LogDir = Join-Path $Root "logs"
New-Item -ItemType Directory -Force $LogDir | Out-Null
$Out = Join-Path $LogDir "llama_server_$Port.out.log"
$Err = Join-Path $LogDir "llama_server_$Port.err.log"
$proc = Start-Process -FilePath $Exe -ArgumentList $ArgList -WorkingDirectory (Split-Path $Exe) `
    -RedirectStandardOutput $Out -RedirectStandardError $Err -WindowStyle Hidden -PassThru
Set-Content -Path (Join-Path $LogDir "llama_server_$Port.pid") -Value $proc.Id -Encoding ascii
Write-Host "Started llama-server PID=$($proc.Id) backend=$Backend model=$Model port=$Port"
Write-Host "Command: $Exe $($ArgList -join ' ')"

$deadline = (Get-Date).AddSeconds($TimeoutSec)
while ((Get-Date) -lt $deadline) {
    if ($proc.HasExited) { throw "llama-server exited early (code $($proc.ExitCode)); see $Err" }
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 3
        if ($h.status -eq "ok") { Write-Host "HEALTH_OK port=$Port PID=$($proc.Id)"; exit 0 }
    } catch { }
    Start-Sleep -Seconds 2
}
throw "llama-server did not become healthy within $TimeoutSec s; see $Err"
