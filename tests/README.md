# tests/

Synthetic tests, no pytest: run each as `.venv/Scripts/python tests/test_<name>.py`; each prints PASS/FAIL lines and
exits non-zero on any failure. Tests never read real labels or anything under a sealed directory.
The shared modules in `src/common/` are covered by a test kept in the authors' project template, which is not part of
this repository.
