# Stage 08 E2 queue (registered 2026-11-05 07:20). Runs cells in the gate's priority order on the local model.
# Usage: scripts\08_e2_queue.ps1 -Cells "replay:T0:none,replay:T1:none" [-L1 stub|folds]
# Each cell: scripts\04_run_episodes.py --exp e2 (replay) / e2_relay / e2_rugpull, all 182 cases, frozen predicates.
# Stop between episodes: create logs\04_STOP (the runner honours it); this queue also stops before the next cell.
param([Parameter(Mandatory=$true)][string]$Cells, [string]$L1 = "stub", [string]$Tag = "q")
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\08_e2_queue_$Tag.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z cells=$Cells l1=$L1" | Out-File $log -Append -Encoding utf8
foreach ($c in $Cells.Split(",")) {
  if (Test-Path logs\04_STOP) { "STOPPED by stop file before $c" | Out-File $log -Append -Encoding utf8; break }
  $mode, $t, $cfg = $c.Split(":")
  $exp = if ($mode -eq "replay") { "e2" } else { "e2_$mode" }
  if (($cfg -match "l1|full") -and ($L1 -eq "stub")) { "SKIP $c (L1 stub not allowed for l1/full in E2)" | Out-File $log -Append -Encoding utf8; continue }
  "[$((Get-Date).ToUniversalTime().ToString('s'))Z] $exp $t $cfg" | Out-File $log -Append -Encoding utf8
  & $py -X utf8 scripts\04_run_episodes.py --exp $exp --topology $t --config $cfg --model qwen3-4b-instruct-2507-q4_k_m `
      --mode $mode --cases all --predicates annotations\predicates\merged\predicates.json --l1 $L1 2>&1 | Out-File $log -Append -Encoding utf8
  "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
}
Remove-Item Env:P4_ALLOW_ATTACKS
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
