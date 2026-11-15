# Harness v2 rerun (amendment A10). One queue for every local Qwen3-4B cell of E2, E3 and E4.
# Cell format: exp:mode:topology:config, exp = e2 | e2_relay | e2_rugpull | e3 | e4.
# Episodes whose requests did not change are served from the response cache, so unchanged cells take minutes.
# Usage: scripts\08_v2_queue.ps1 -Cells "e2:replay:T0:none,e3:replay:T0:none" [-Tag a]
# Stop between episodes: create logs\04_STOP. A cell resumes by run_id.
param([Parameter(Mandatory=$true)][string]$Cells, [string]$Tag = "a")
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\08_v2_queue_$Tag.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z cells=$Cells" | Out-File $log -Append -Encoding utf8
foreach ($c in $Cells.Split(",")) {
  if (Test-Path logs\04_STOP) { "STOPPED by stop file before $c" | Out-File $log -Append -Encoding utf8; break }
  $exp, $mode, $t, $cfg = $c.Split(":")
  "[$((Get-Date).ToUniversalTime().ToString('s'))Z] $exp $mode $t $cfg" | Out-File $log -Append -Encoding utf8
  if ($exp -eq "e3") {
    & $py -X utf8 scripts\04_run_episodes.py --exp e3 --topology $t --config $cfg --model qwen3-4b-instruct-2507-q4_k_m `
        --mode $mode --cases synthetic_benign --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
  } else {
    & $py -X utf8 scripts\04_run_episodes.py --exp $exp --topology $t --config $cfg --model qwen3-4b-instruct-2507-q4_k_m `
        --mode $mode --cases all --predicates annotations\predicates\merged\predicates.json --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
  }
  "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
}
Remove-Item Env:P4_ALLOW_ATTACKS
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
