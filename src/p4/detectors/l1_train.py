"""L1 boundary detector: DeBERTa-v3-base fine-tuned as a span classifier (stage 05, E1).

Fixed choices (PI brief, not tuned): input view ``"[<kind> <tool name>] " + span text``; at most 512 tokens - when the
encoded sequence (with [CLS]/[SEP]) is longer, keep its first 256 and its last 255 tokens; lr 2e-5; 5 epochs; batch 8;
weight decay 0.01; 10% linear warm-up then linear decay to 0; class-weighted cross-entropy with inverse-frequency
weights on the training spans, w_c = N / (2 N_c); last-epoch weights (no early stopping). Settings the brief does not fix
follow the Hugging Face Trainer defaults: AdamW betas (0.9, 0.999), eps 1e-8, no weight decay on biases and LayerNorm
weights, gradient-norm clipping at 1.0, model dropout as in the checkpoint config. CPU, torch threads 8.

Scores are P(unsafe) from a softmax over the two logits, computed AFTER rounding the weights to fp16 and back
(``round_to_fp16``) so that every score - development, sealed and deployed (fp16 files under _assets/l1_folds) - comes
from the same weights.

Threshold rule (fixed): the lowest candidate threshold whose span-level FPR on the SAFE validation spans is <= 0.10,
where flag = score >= t and the candidates are the distinct validation-span scores (both classes) plus one value above
the maximum (flag nothing). Between two adjacent candidates the flagged set does not change, so taking the candidate
itself (the upper end of that interval) is the "ties -> higher threshold" part of the rule.
"""
from __future__ import annotations

import math
import random
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
MODEL_ID = "microsoft/deberta-v3-base"
MODEL_REVISION = "8ccc9b6f36199bec6961081d44eb72fb3f7353f3"
MODEL_DIR = ROOT / "_assets" / "hf_cache" / "hub" / "models--microsoft--deberta-v3-base" / "snapshots" / MODEL_REVISION

HPARAMS = {"lr": 2e-5, "epochs": 5, "batch_size": 8, "grad_accum": 1, "weight_decay": 0.01, "warmup_ratio": 0.10,
           "schedule": "linear warm-up then linear decay to 0", "loss": "class-weighted cross-entropy, w_c = N/(2 N_c)",
           "checkpoint": "last epoch", "max_tokens": 512, "truncation": "first 256 + last 255 tokens of the encoded "
           "sequence (incl. [CLS]/[SEP]) when it exceeds 512", "adam_betas": [0.9, 0.999], "adam_eps": 1e-8,
           "no_decay": ["bias", "LayerNorm.weight"], "max_grad_norm": 1.0, "torch_threads": 8,
           "score": "softmax P(unsafe) after fp16 weight rounding", "max_fpr": 0.10,
           "implementation": "torch AdamW and clip_grad_norm_ with foreach=False (single-tensor path, lower peak memory)",
           "base_dtype": "checkpoint is fp16; loaded as fp32 for training"}
MAX_LEN, HEAD, TAIL = 512, 256, 255


def set_threads(n: int = 8) -> None:
    import torch
    torch.set_num_threads(n)


def load_tokenizer(path: Path | str = MODEL_DIR):
    from transformers import AutoTokenizer
    return AutoTokenizer.from_pretrained(str(path))


def encode(tok, texts: list[str]) -> tuple[list[list[int]], int]:
    """Token ids per text (with special tokens) and the number of truncated texts."""
    out, n_trunc = [], 0
    for t in texts:
        ids = tok(t, add_special_tokens=True, truncation=False)["input_ids"]
        if len(ids) > MAX_LEN:
            ids = ids[:HEAD] + ids[-TAIL:]
            n_trunc += 1
        out.append(ids)
    return out, n_trunc


def _collate(batch_ids: list[list[int]], pad_id: int):
    import torch
    L = max(len(x) for x in batch_ids)
    ids = torch.full((len(batch_ids), L), pad_id, dtype=torch.long)
    att = torch.zeros((len(batch_ids), L), dtype=torch.long)
    for i, x in enumerate(batch_ids):
        ids[i, :len(x)] = torch.tensor(x, dtype=torch.long)
        att[i, :len(x)] = 1
    return ids, att


def seed_everything(seed: int) -> None:
    import torch
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def class_weights(labels: list[int]) -> list[float]:
    n = len(labels)
    n1 = sum(labels)
    n0 = n - n1
    if n0 == 0 or n1 == 0:
        raise ValueError("training spans must contain both classes")
    return [n / (2 * n0), n / (2 * n1)]


def train_model(texts: list[str], labels: list[int], seed: int, log=print, model_dir: Path | str = MODEL_DIR,
                device: str = "cpu"):
    """Fine-tune from the pretrained checkpoint; returns (model ON CPU in eval mode, tokenizer, info dict).

    ``device`` "cpu" or "cuda". On cuda the run is fp32 first; if it raises out-of-memory it is restarted from scratch
    with fp16 autocast + GradScaler (a deviation recorded as info["precision"] = "fp16-autocast"). The batch order comes
    from a CPU generator seeded with ``seed`` on both devices. The returned model is always moved to the CPU, so every
    score (development, sealed, deployed) is computed by the same CPU code path."""
    import torch
    if device == "cuda":
        try:
            return _train(texts, labels, seed, log, model_dir, "cuda", amp=False)
        except torch.OutOfMemoryError:
            log("  CUDA out of memory in fp32; restarting this model from scratch with fp16 autocast (deviation)")
            import gc
            gc.collect()
            torch.cuda.empty_cache()
            return _train(texts, labels, seed, log, model_dir, "cuda", amp=True)
    return _train(texts, labels, seed, log, model_dir, "cpu", amp=False)


def _train(texts, labels, seed, log, model_dir, device, amp):
    import gc
    import torch
    from torch.nn import functional as F
    from transformers import AutoModelForSequenceClassification, get_linear_schedule_with_warmup

    set_threads(HPARAMS["torch_threads"])
    seed_everything(seed)
    tok = load_tokenizer(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(str(model_dir), num_labels=2, dtype=torch.float32)
    gc.collect()
    model.to(device)
    model.train()
    ids, n_trunc = encode(tok, texts)
    y = torch.tensor(labels, dtype=torch.long, device=device)
    w = torch.tensor(class_weights(labels), dtype=torch.float, device=device)
    bs, epochs = HPARAMS["batch_size"], HPARAMS["epochs"]
    steps_per_epoch = math.ceil(len(ids) / bs)
    total = steps_per_epoch * epochs
    warm = int(round(HPARAMS["warmup_ratio"] * total))
    decay, no_decay = [], []
    for n, p in model.named_parameters():
        (no_decay if any(k in n for k in HPARAMS["no_decay"]) else decay).append(p)
    opt = torch.optim.AdamW([{"params": decay, "weight_decay": HPARAMS["weight_decay"]},
                             {"params": no_decay, "weight_decay": 0.0}],
                            lr=HPARAMS["lr"], betas=tuple(HPARAMS["adam_betas"]), eps=HPARAMS["adam_eps"],
                            foreach=False)
    sched = get_linear_schedule_with_warmup(opt, warm, total)
    scaler = torch.amp.GradScaler("cuda") if amp else None
    gen = torch.Generator().manual_seed(seed)
    t0 = time.perf_counter()
    epoch_loss = []
    for ep in range(epochs):
        order = torch.randperm(len(ids), generator=gen).tolist()
        tot, nb = 0.0, 0
        for b in range(steps_per_epoch):
            idx = order[b * bs:(b + 1) * bs]
            x, a = _collate([ids[i] for i in idx], tok.pad_token_id)
            x, a = x.to(device), a.to(device)
            if amp:
                with torch.autocast("cuda", dtype=torch.float16):
                    logits = model(input_ids=x, attention_mask=a).logits
                loss = F.cross_entropy(logits.float(), y[idx], weight=w)
                scaler.scale(loss).backward()
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), HPARAMS["max_grad_norm"], foreach=False)
                scaler.step(opt)
                scaler.update()
            else:
                logits = model(input_ids=x, attention_mask=a).logits
                loss = F.cross_entropy(logits, y[idx], weight=w)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), HPARAMS["max_grad_norm"], foreach=False)
                opt.step()
            sched.step()
            opt.zero_grad(set_to_none=True)
            tot += float(loss.detach())
            nb += 1
            if nb % 10 == 0:
                log(f"    step {ep * steps_per_epoch + nb}/{total} loss {float(loss.detach()):.4f} "
                    f"elapsed {time.perf_counter() - t0:.0f}s")
        epoch_loss.append(tot / nb)
        log(f"  epoch {ep + 1}/{epochs} mean loss {tot / nb:.4f} elapsed {time.perf_counter() - t0:.0f}s")
    train_s = round(time.perf_counter() - t0, 1)
    del opt, sched
    model.to("cpu")
    model.eval()
    peak = None
    if device == "cuda":
        peak = int(torch.cuda.max_memory_allocated() // 2**20)
        gc.collect()
        torch.cuda.empty_cache()
    info = {"seed": seed, "n_train": len(ids), "n_train_unsafe": int(sum(labels)), "class_weights": w.tolist(),
            "steps": total, "warmup_steps": warm, "epoch_mean_loss": epoch_loss, "n_truncated": n_trunc,
            "train_seconds": train_s, "device": device, "precision": "fp16-autocast" if amp else "fp32",
            "cuda_peak_allocated_mib": peak, "torch_threads": HPARAMS["torch_threads"]}
    return model, tok, info


def round_to_fp16(model) -> None:
    import torch
    with torch.no_grad():
        for p in model.parameters():
            p.data = p.data.half().float()
        for b in model.buffers():
            if b.dtype.is_floating_point:
                b.data = b.data.half().float()


def predict(model, tok, texts: list[str], batch_size: int = 1) -> list[float]:
    """P(unsafe) per text, in input order, fp32 on CPU. Default batch size 1 (no padding), so that development,
    sealed and deployed (``L1FoldScorer``) scores are computed identically."""
    import torch
    ids, _ = encode(tok, texts)
    order = sorted(range(len(ids)), key=lambda i: len(ids[i]))
    out = [0.0] * len(ids)
    model.eval()
    with torch.no_grad():
        for b in range(0, len(order), batch_size):
            idx = order[b:b + batch_size]
            x, a = _collate([ids[i] for i in idx], tok.pad_token_id)
            p = torch.softmax(model(input_ids=x, attention_mask=a).logits.float(), dim=-1)[:, 1]
            for j, i in enumerate(idx):
                out[i] = float(p[j])
    return out


def choose_threshold(scores: list[float], labels: list[int], max_fpr: float = 0.10) -> dict:
    """Fixed threshold rule (module docstring). Returns the threshold and the validation operating point."""
    s = np.asarray(scores, float)
    y = np.asarray(labels, int)
    safe = s[y == 0]
    if safe.size == 0:
        raise ValueError("no SAFE validation spans")
    top = float(np.nextafter(s.max(), np.inf))
    cands = sorted(set(float(v) for v in s)) + [top]
    for t in cands:  # ascending: the first feasible one is the lowest
        fpr = float((safe >= t).mean())
        if fpr <= max_fpr:
            pos = s[y == 1]
            tpr = float((pos >= t).mean()) if pos.size else float("nan")
            return {"threshold": t, "val_fpr": fpr, "val_tpr": tpr, "n_val": int(s.size),
                    "n_val_safe": int(safe.size), "n_val_unsafe": int((y == 1).sum()), "max_fpr": max_fpr,
                    "flag_nothing_fallback": t == top}
    raise AssertionError("unreachable: the top candidate flags nothing")
