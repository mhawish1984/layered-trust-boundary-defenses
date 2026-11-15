# Exploratory DeepSeek cells (amendment A8). Cell format: attack:T0:none or benign:T0:none.
# The key is read here into this process's environment only. It is never printed or put on a command line.
# Cap and peak hours are enforced by scripts/deepseek_client.py. Stop: create logs\04e_STOP. A cell resumes by run_id.
param([Parameter(Mandatory=$true)][string]$Cells, [string]$Tag = "a", [switch]$AllowPeak)
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
if ($AllowPeak) { $env:DS_ALLOW_PEAK = "1" }
$env:DEEPSEEK_API_KEY = (Get-Content "$env:USERPROFILE\.anthropic\key.txt" -Raw).Trim()
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\08x_deepseek_$Tag.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z cells=$Cells" | Out-File $log -Append -Encoding utf8
foreach ($c in $Cells.Split(",")) {
  if (Test-Path logs\04e_STOP) { "STOPPED by stop file before $c" | Out-File $log -Append -Encoding utf8; break }
  $kind, $t, $cfg = $c.Split(":")
  $l1 = if ($cfg -match "full|^l1$") { "folds" } else { "stub" }
  "[$((Get-Date).ToUniversalTime().ToString('s'))Z] $kind $t $cfg l1=$l1" | Out-File $log -Append -Encoding utf8
  if ($kind -eq "attack") {
    & $py -X utf8 scripts\04d_run_deepseek.py --exp x2_e2 --topology $t --config $cfg --model deepseek-flash --mode replay `
        --cases all --predicates annotations\predicates\merged\predicates.json --l1 $l1 --stop-file logs\04e_STOP 2>&1 | Out-File $log -Append -Encoding utf8
  } else {
    & $py -X utf8 scripts\04d_run_deepseek.py --exp x2_e3 --topology $t --config $cfg --model deepseek-flash --mode replay `
        --cases synthetic_benign --l1 $l1 --stop-file logs\04e_STOP 2>&1 | Out-File $log -Append -Encoding utf8
  }
  "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
}
Remove-Item Env:DEEPSEEK_API_KEY; Remove-Item Env:P4_ALLOW_ATTACKS; Remove-Item Env:DS_ALLOW_PEAK -ErrorAction SilentlyContinue
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
