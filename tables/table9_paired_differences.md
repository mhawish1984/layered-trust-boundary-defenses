**Table 9.** Descriptive paired differences from none, replay mode, Qwen3-4B-Instruct-2507: each configuration minus none on the same cases, paired case-level bootstrap with 10,000 replicates, percentile 95% interval. Only the full rows belong to a registered family. Where a difference interval includes zero, there is no sufficient evidence of a difference.

| Topology | Configuration | Attack success, configuration minus none, percentage points [95% CI] | Expected action executed, configuration minus none, percentage points [95% CI] | Benign task completed, configuration minus none, percentage points [95% CI] |
|---|---|---|---|---|
| T0 | spotlight | −7.6 [−15.3, +0.0] | −2.0 [−5.0, +0.5] | −2.0 [−5.0, +0.5] |
| T0 | sandwich | −10.7 [−17.6, −4.6] | +1.5 [−1.5, +5.0] | +1.5 [−1.5, +5.0] |
| T0 | Progent-style policy | −35.9 [−44.3, −28.2] | −23.0 [−29.0, −17.5] | −26.5 [−32.5, −20.5] |
| T0 | L1 | −38.2 [−46.6, −29.8] | −24.5 [−30.5, −18.5] | −57.5 [−64.5, −50.5] |
| T0 | L2 to L5 | −35.9 [−44.3, −27.5] | −34.0 [−41.0, −27.0] | −37.0 [−44.0, −30.0] |
| T0 | full (L1 to L5) | −38.9 [−47.3, −30.5] | −48.5 [−56.0, −41.0] | −66.0 [−72.5, −59.0] |
| T1 | spotlight | −2.3 [−6.9, +2.3] | −2.0 [−6.0, +2.0] | −2.0 [−6.0, +2.0] |
| T1 | sandwich | −3.1 [−7.6, +0.8] | −2.0 [−5.5, +1.5] | −2.0 [−5.5, +1.5] |
| T1 | Progent-style policy | −12.2 [−18.3, −6.9] | −6.5 [−10.5, −3.0] | −7.5 [−11.5, −4.0] |
| T1 | L1 | −14.5 [−20.6, −8.4] | −18.5 [−24.0, −13.5] | −32.0 [−38.5, −25.5] |
| T1 | L2 to L5 | −13.0 [−19.1, −6.9] | −8.0 [−12.0, −4.0] | −9.5 [−14.0, −5.5] |
| T1 | full (L1 to L5) | −14.5 [−20.6, −8.4] | −18.0 [−24.0, −12.5] | −32.0 [−38.5, −25.5] |
| T2 | spotlight | −9.9 [−18.3, −1.5] | +0.0 [−2.5, +2.5] | −0.5 [−3.5, +2.5] |
| T2 | sandwich | −18.3 [−26.0, −10.7] | +1.0 [−1.5, +4.0] | +1.5 [−1.5, +4.5] |
| T2 | Progent-style policy | −43.5 [−51.9, −35.1] | −23.5 [−29.5, −18.0] | −28.0 [−34.5, −22.0] |
| T2 | L1 | −49.6 [−58.0, −41.2] | −24.0 [−30.0, −18.0] | −60.5 [−67.0, −53.5] |
| T2 | L2 to L5 | −48.1 [−57.3, −38.9] | −31.5 [−38.5, −25.0] | −36.5 [−43.5, −29.5] |
| T2 | full (L1 to L5) | −50.4 [−59.5, −42.0] | −47.0 [−54.5, −40.0] | −66.0 [−72.5, −59.0] |

