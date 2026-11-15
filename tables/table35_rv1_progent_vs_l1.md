**Table 35.** The Progent-style policy against the detector alone, paired by case, replay mode, Qwen3-4B-Instruct-2507. Attack columns use the 131 reachable attacks; utility columns use the 200 synthetic tasks. Differences are Progent-style minus L1 in percentage points, paired case bootstrap with 10,000 replicates, percentile 95% interval; the McNemar test is exact, two-sided and unadjusted. Tasks lost count expected actions lost against no defense. Post-review, descriptive.

| Topology | Attack successes, Progent-style vs L1 | Discordant cases (Progent-style only / L1 only) | Exact McNemar p | Attack success difference [95% CI] | Expected action difference [95% CI] | Benign completion difference [95% CI] | Expected actions lost: L1 / Progent-style / full | Progent-style loss as a share of the full stack's loss |
|---|---|---|---|---|---|---|---|---|
| T0 | 4 vs 1 | 3 / 0 | 0.25 | +2.3 [+0.0, +5.3] | +1.5 [−5.5, +8.5] | +31.0 [+23.5, +38.0] | 49 / 46 / 97 | 0.47 |
| T1 | 3 vs 0 | 3 / 0 | 0.25 | +2.3 [+0.0, +5.3] | +12.0 [+7.5, +17.0] | +24.5 [+18.5, +30.5] | 37 / 13 / 36 | 0.36 |
| T2 | 10 vs 2 | 8 / 0 | 0.0078 | +6.1 [+2.3, +10.7] | +0.5 [−6.5, +7.5] | +32.5 [+25.5, +39.5] | 48 / 47 / 94 | 0.50 |
