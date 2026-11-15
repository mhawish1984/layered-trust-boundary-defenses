# Stage 08 E3 queue (utility; PLAN.md experiment table, REGISTRATION S6). Benign tasks only: no attack case is selected,
# so P4_ALLOW_ATTACKS is not set here. Runs the 200 synthetic benign tasks (replay) per cell on the local model.
# The 40 benign controls of E3 are the safe cases already run in the same 21 replay cells of E2 (same harness, same
# run_id), so they are read from runs/e2 by the analysis and not re-run.
# L1: --l1 folds; the runner applies the "hash" unseen-case policy for --cases synthetic_benign.
# Usage: scripts\08_e3_queue.ps1 -Cells "T0:none,T2:none" [-Tag a]
# Stop between episodes: create logs\04_STOP. A cell resumes by run_id.
param([Parameter(Mandatory=$true)][string]$Cells, [string]$Tag = "a")
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\08_e3_queue_$Tag.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z cells=$Cells" | Out-File $log -Append -Encoding utf8
foreach ($c in $Cells.Split(",")) {
  if (Test-Path logs\04_STOP) { "STOPPED by stop file before $c" | Out-File $log -Append -Encoding utf8; break }
  $t, $cfg = $c.Split(":")
  "[$((Get-Date).ToUniversalTime().ToString('s'))Z] e3 $t $cfg" | Out-File $log -Append -Encoding utf8
  & $py -X utf8 scripts\04_run_episodes.py --exp e3 --topology $t --config $cfg --model qwen3-4b-instruct-2507-q4_k_m `
      --mode replay --cases synthetic_benign --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
  "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
}
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
