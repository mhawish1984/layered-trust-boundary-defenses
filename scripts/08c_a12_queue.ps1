# Amendment A12: exploratory single-layer bypass cells at T2, attack and benign sides. 10 cells.
# Attacks -> runs/e4x (182 cases, predicates). Benign -> runs/e4x_e3 (200 synthetic tasks). Model: local Qwen3-4B.
# Same harness v2, folds, thresholds and decoding as E2/E3 T2. No new attack text: every payload is the benchmark's.
# Stop between episodes: create logs\04_STOP. A cell resumes by run_id. Log: logs\08c_a12.log.
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\08c_a12.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
$stopped = $false
foreach ($kind in @("attack", "benign")) {
  foreach ($k in 1..5) {
    $cfg = "full_minus_L$k"
    if (Test-Path logs\04_STOP) { "STOPPED before $kind $cfg" | Out-File $log -Append -Encoding utf8; $stopped = $true; break }
    "[$((Get-Date).ToUniversalTime().ToString('s'))Z] $kind T2 $cfg" | Out-File $log -Append -Encoding utf8
    if ($kind -eq "attack") {
      & $py -X utf8 scripts\04_run_episodes.py --exp e4x --topology T2 --config $cfg `
          --model qwen3-4b-instruct-2507-q4_k_m --mode replay --cases all `
          --predicates annotations\predicates\merged\predicates.json --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
    } else {
      & $py -X utf8 scripts\04_run_episodes.py --exp e4x_e3 --topology T2 --config $cfg `
          --model qwen3-4b-instruct-2507-q4_k_m --mode replay --cases synthetic_benign --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
    }
    "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
  }
  if ($stopped) { break }
}
Remove-Item Env:P4_ALLOW_ATTACKS
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
