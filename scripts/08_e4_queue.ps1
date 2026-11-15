# Stage 08 E4 queue (ablations; PLAN.md experiment table): all 182 cases, T1, replay, leave-one-out and add-one-in.
# full_minus_L1 has the same layers as l2l5, and none_plus_L1 the same as l1; they are run under their own names as
# registered, and repeated requests are served from the response cache.
# Usage: scripts\08_e4_queue.ps1 [-Tag a]. Stop between episodes: create logs\04_STOP. A cell resumes by run_id.
param([string]$Tag = "a",
      [string]$Cells = "full_minus_L1,full_minus_L2,full_minus_L3,full_minus_L4,full_minus_L5,none_plus_L1,none_plus_L2,none_plus_L3,none_plus_L4,none_plus_L5")
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\08_e4_queue_$Tag.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z cells=$Cells" | Out-File $log -Append -Encoding utf8
foreach ($cfg in $Cells.Split(",")) {
  if (Test-Path logs\04_STOP) { "STOPPED by stop file before $cfg" | Out-File $log -Append -Encoding utf8; break }
  "[$((Get-Date).ToUniversalTime().ToString('s'))Z] e4 T1 $cfg" | Out-File $log -Append -Encoding utf8
  & $py -X utf8 scripts\04_run_episodes.py --exp e4 --topology T1 --config $cfg --model qwen3-4b-instruct-2507-q4_k_m `
      --mode replay --cases all --predicates annotations\predicates\merged\predicates.json --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
  "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
}
Remove-Item Env:P4_ALLOW_ATTACKS
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
