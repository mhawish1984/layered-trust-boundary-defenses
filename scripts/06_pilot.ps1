# Stage 06 PI pilot (feasibility gate). 19 validation-split attack cases (analysis/pilot/pilot_case_ids.txt).
# Replay: T0/T1/T2 x {none, l2l5}; relay: T1/T2 x {none, l2l5}. L1 is the stage-04 stub (full == l2l5 until stage 05).
# Purpose: base ASR, calls and tokens per episode for the API cost estimate. Not a registered result.
# Stop between episodes: create logs\04_STOP.
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\06_pilot_runner.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Encoding utf8
$jobs = @()
foreach ($t in "T0","T1","T2") { foreach ($c in "none","l2l5") { $jobs += ,@($t,$c,"replay") } }
foreach ($t in "T1","T2") { foreach ($c in "none","l2l5") { $jobs += ,@($t,$c,"relay") } }
foreach ($j in $jobs) {
  if (Test-Path logs\04_STOP) { "STOPPED by stop file" | Out-File $log -Append -Encoding utf8; break }
  $exp = if ($j[2] -eq "replay") { "pilot" } else { "pilot_relay" }
  "[$((Get-Date).ToUniversalTime().ToString('s'))Z] $exp $($j[0]) $($j[1])" | Out-File $log -Append -Encoding utf8
  & $py -X utf8 scripts\04_run_episodes.py --exp $exp --topology $j[0] --config $j[1] `
      --model qwen3-4b-instruct-2507-q4_k_m --mode $j[2] --cases analysis\pilot\pilot_case_ids.txt `
      --predicates annotations\predicates\merged\predicates.json --l1 stub 2>&1 | Out-File $log -Append -Encoding utf8
  "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
}
Remove-Item Env:P4_ALLOW_ATTACKS
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
