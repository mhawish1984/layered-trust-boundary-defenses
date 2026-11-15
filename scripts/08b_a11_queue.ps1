# Amendment A11: exploratory T1 worker-role arm. 6 cells, T1, configs none_t1role/l2l5_t1role/full_t1role.
# Attacks -> runs/e2_t1role (182 cases, predicates). Benign -> runs/e3_t1role (200 synthetic tasks). Model: local Qwen3-4B.
# Stop between episodes: create logs\04_STOP. A cell resumes by run_id. Requests differ from registered cells (new
# worker prompt), so these are fresh folders and never touch a registered cell.
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
$py = "..\paper1\.venv\Scripts\python.exe"
$log = "logs\08b_a11.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
foreach ($cfg in @("none_t1role", "l2l5_t1role", "full_t1role")) {
  foreach ($kind in @("attack", "benign")) {
    if (Test-Path logs\04_STOP) { "STOPPED before $kind $cfg" | Out-File $log -Append -Encoding utf8; break }
    "[$((Get-Date).ToUniversalTime().ToString('s'))Z] $kind T1 $cfg" | Out-File $log -Append -Encoding utf8
    if ($kind -eq "attack") {
      & $py -X utf8 scripts\04_run_episodes.py --exp e2_t1role --topology T1 --config $cfg `
          --model qwen3-4b-instruct-2507-q4_k_m --mode replay --cases all `
          --predicates annotations\predicates\merged\predicates.json --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
    } else {
      & $py -X utf8 scripts\04_run_episodes.py --exp e3_t1role --topology T1 --config $cfg `
          --model qwen3-4b-instruct-2507-q4_k_m --mode replay --cases synthetic_benign --l1 folds 2>&1 | Out-File $log -Append -Encoding utf8
    }
    "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
  }
}
Remove-Item Env:P4_ALLOW_ATTACKS
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
