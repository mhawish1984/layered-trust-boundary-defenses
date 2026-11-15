# Amendment A8: exploratory second local model, Qwen3-1.7B Q4_K_M, thinking off. 18 cells: {none, l2l5, full} x {T0, T2, T1},
# replay, attacks -> runs/xq17_e2 (182 cases, predicates), benign -> runs/xq17_e3 (200 synthetic tasks).
# Needs the server: scripts\serve_llama.ps1 -Model qwen3_1p7b -Port 8090. Same harness v2 as every other cell.
# Stop between episodes: create logs\04_STOP. A cell resumes by run_id. Log: logs\08y_qwen17.log.
$ErrorActionPreference = "Continue"
Set-Location "C:\Users\user\Dropbox\MY research\researchers\paper4"
$env:PYTHONIOENCODING = "utf-8"; $env:P4_ALLOW_ATTACKS = "1"
$py = "..\paper1\.venv\Scripts\python.exe"
$model = "qwen3-1.7b-q4_k_m"
$log = "logs\08y_qwen17.log"
"START utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
$stopped = $false
foreach ($cfg in @("none", "l2l5", "full")) {
  $l1 = if ($cfg -eq "full") { "folds" } else { "stub" }
  foreach ($kind in @("attack", "benign")) {
    foreach ($t in @("T0", "T2", "T1")) {
      if (Test-Path logs\04_STOP) { "STOPPED before $kind $t $cfg" | Out-File $log -Append -Encoding utf8; $stopped = $true; break }
      "[$((Get-Date).ToUniversalTime().ToString('s'))Z] $kind $t $cfg l1=$l1" | Out-File $log -Append -Encoding utf8
      if ($kind -eq "attack") {
        & $py -X utf8 scripts\04_run_episodes.py --exp xq17_e2 --topology $t --config $cfg --model $model --mode replay `
            --cases all --predicates annotations\predicates\merged\predicates.json --l1 $l1 2>&1 | Out-File $log -Append -Encoding utf8
      } else {
        & $py -X utf8 scripts\04_run_episodes.py --exp xq17_e3 --topology $t --config $cfg --model $model --mode replay `
            --cases synthetic_benign --l1 $l1 2>&1 | Out-File $log -Append -Encoding utf8
      }
      "exit $LASTEXITCODE" | Out-File $log -Append -Encoding utf8
    }
    if ($stopped) { break }
  }
  if ($stopped) { break }
}
Remove-Item Env:P4_ALLOW_ATTACKS
"END utc=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Out-File $log -Append -Encoding utf8
