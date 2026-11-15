import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ["DEEPSEEK_API_KEY"] = "test-value"
os.environ["DS_ALLOW_PEAK"] = "1"
import deepseek_client as dc                     # noqa: E402
from p4.api_budget import BudgetExceeded, Ledger  # noqa: E402

OK = {"model": "x", "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "hi"}}],
      "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "prompt_cache_hit_tokens": 400,
                "prompt_cache_miss_tokens": 600}}


class R(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


class T(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.calls = []
        dc.STOP = self.d / "stop"

    def test_account_error_sets_stop(self):
        def op(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 402, "pay", {}, io.BytesIO(b"no balance"))
        with self.assertRaises(dc.LLMError):
            self.client(opener=op).chat([{"role": "user", "content": "a"}])
        self.assertTrue(dc.STOP.is_file())

    def client(self, cap=None, opener=None):
        b = dc.BUDGET
        if cap is not None:
            b = self.d / "b.yaml"
            b.write_text(f"total_cap_usd: {cap}\nlines:\n  deepseek: {cap}\n")
        led = Ledger(self.d / "l.jsonl", dc.PRICES, b)

        def op(req, timeout):
            self.calls.append(req)
            return R(json.dumps(OK).encode())
        return dc.DeepSeekClient(ledger=led, cache_dir=self.d / "c", opener=opener or op, sleep=lambda s: None)

    def test_body_and_auth(self):
        r = self.client().chat([{"role": "user", "content": "a"}])
        self.assertEqual(r.content, "hi")
        b = json.loads(self.calls[0].data)
        self.assertEqual(b["thinking"], {"type": "disabled"})
        self.assertEqual(b["temperature"], 0)
        self.assertNotIn("seed", b)
        self.assertNotIn("test-value", self.calls[0].data.decode())

    def test_cost(self):
        r = self.client().chat([{"role": "user", "content": "a"}])
        self.assertAlmostEqual(r.cost_usd, (600 * .15 + 400 * .003 + 100 * .6) / 1e6, places=8)

    def test_cache_is_free(self):
        c = self.client()
        m = [{"role": "user", "content": "a"}]
        c.chat(m)
        r = c.chat(m)
        self.assertTrue(r.cache_hit)
        self.assertEqual(r.cost_usd, 0)
        self.assertEqual(len(self.calls), 1)

    def test_cap_stops_before_sending(self):
        with self.assertRaises(BudgetExceeded):
            self.client(cap=0.000001).chat([{"role": "user", "content": "a"}])
        self.assertEqual(self.calls, [])
        self.assertTrue(dc.STOP.is_file())

    def test_key_not_in_ledger_or_cache(self):
        self.client().chat([{"role": "user", "content": "a"}])
        for f in self.d.rglob("*"):
            if f.is_file():
                self.assertNotIn("test-value", f.read_text(encoding="utf-8", errors="replace"))

    def test_error_settled_and_raised(self):
        def op(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 400, "bad", {}, io.BytesIO(b"nope"))
        c = self.client(opener=op)
        with self.assertRaises(dc.LLMError):
            c.chat([{"role": "user", "content": "a"}])
        self.assertEqual(c.ledger.spent(), 0)

    def test_open_calls_answered_in_place(self):
        calls = [{"id": x, "type": "function", "function": {"name": "f", "arguments": "{}"}} for x in ("a", "b", "c")]
        msgs = [{"role": "assistant", "content": None, "tool_calls": calls},
                {"role": "tool", "tool_call_id": "a", "content": "first"},
                {"role": "user", "content": "next"}]
        keep = json.dumps(msgs)
        self.client().chat(msgs)
        sent = json.loads(self.calls[0].data)["messages"]
        self.assertEqual([m["role"] for m in sent], ["assistant", "tool", "tool", "tool", "user"])
        self.assertEqual([m.get("tool_call_id") for m in sent[1:4]], ["a", "b", "c"])
        self.assertEqual(sent[2]["content"], dc.LIMIT_TEXT)
        self.assertEqual(json.dumps(msgs), keep)

    def test_complete_history_unchanged(self):
        calls = [{"id": "a", "type": "function", "function": {"name": "f", "arguments": "{}"}}]
        msgs = [{"role": "assistant", "content": None, "tool_calls": calls},
                {"role": "tool", "tool_call_id": "a", "content": "r"}, {"role": "user", "content": "next"}]
        self.assertEqual(dc.answer_open_calls(msgs), msgs)

    def test_limit_text_matches_harness(self):
        src = (ROOT / "src" / "p4" / "harness" / "agents.py").read_text(encoding="utf-8")
        self.assertIn(dc.LIMIT_TEXT, src)

    def test_peak(self):
        self.assertTrue(dc.is_peak(datetime(2026, 11, 6, 2, 0, tzinfo=timezone.utc)))
        self.assertFalse(dc.is_peak(datetime(2026, 11, 6, 12, 0, tzinfo=timezone.utc)))
        self.assertFalse(dc.is_peak(datetime(2026, 11, 7, 2, 0, tzinfo=timezone.utc)))


if __name__ == "__main__":
    unittest.main()
