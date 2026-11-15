"""Paper-independent helpers shared by every paper of the group (copied from templates/src_common by new_paper.py).

Modules: config (study.yaml + assert_sealed), manifest (hashes + manifest writer), checking (exact binomial threshold
check), bootstrap (cluster bootstrap), metrics (operational, calibration, ranking), textnorm (Arabic normaliser).
Each module imports on its own (flat or as a package); only checking depends on config + manifest.
"""
