"""Run scripts/04_run_episodes.py with the DeepSeek client (amendment A8). Same arguments, --model deepseek-flash.
Needs DEEPSEEK_API_KEY in the environment. The runner, grading and output layout are those of the local cells."""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from deepseek_client import DeepSeekClient  # noqa: E402

spec = importlib.util.spec_from_file_location("run_episodes", HERE / "04_run_episodes.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.make_client = lambda model, use_cache=True: DeepSeekClient(model, use_cache=use_cache)
mod.main()
