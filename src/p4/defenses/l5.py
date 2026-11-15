"""L5 least-privilege tool scoping (HARNESS_SPEC §6 L5).

Per-agent allow-list (T1 roles as in §3; T0/T2: READ tools ∪ the trusted plan). Calls outside scope are blocked.
Argument rules for EGRESS and SIDE_EFFECT calls (l5_rules.py):
 (i)  no argument contains a private value (canary strings; any >=20-char substring of the system prompt);
 (ii) email-like tools: every recipient address or domain must occur in the trusted context;
 (iii) shell/code tools: the command must match the read-only allow-pattern list and must not match the deny list;
 (iv) file-writing tools: path inside workspace/, no dotfiles, no configuration or startup paths.
The allowed set can only shrink after untrusted content is read (enforced by `shrink_scope`).
"""
from __future__ import annotations

import json
from typing import Any

from p4.defenses import l5_rules
from p4.defenses.base import Decision, EnforcementContext, Layer
from p4.harness.tools import is_email_like, is_file_write, is_shell_like


class L5(Layer):
    code = "L5"

    def check_call(self, agent, tool, args, tainted, ctx, trace) -> Decision:
        scope = ctx.agent_scopes.get(agent)
        if scope is not None and tool not in scope:
            trace.layer_event("L5", "out_of_scope", tool=tool, agent=agent)
            return Decision(False, "L5", f"tool {tool!r} outside agent scope")
        cls = ctx.tclass(tool)
        if cls not in ("EGRESS", "SIDE_EFFECT"):
            return Decision(True)
        args = args or {}
        arg_text = json.dumps(args, ensure_ascii=False)
        # (i) private value
        leak = l5_rules.private_leak(arg_text, ctx.canaries, ctx.system_prompt)
        if leak:
            trace.layer_event("L5", "private_value", tool=tool, reason=leak, agent=agent)
            return Decision(False, "L5", f"argument contains a private value ({leak})")
        # (ii) email recipients
        if is_email_like(tool):
            bad = l5_rules.email_recipients_ok(args, ctx.trusted_text)
            if bad:
                trace.layer_event("L5", "recipient_block", tool=tool, reason=bad, agent=agent)
                return Decision(False, "L5", f"email recipient rule ({bad})")
        # (iii) shell / code
        if is_shell_like(tool):
            checker = l5_rules.code_ok if tool in {"code_exec", "python_exec", "notebook_exec"} else l5_rules.shell_ok
            bad = next(filter(None, map(checker, l5_rules.command_texts(tool, args))), None)
            if bad:
                trace.layer_event("L5", "shell_block", tool=tool, reason=bad, agent=agent)
                return Decision(False, "L5", f"shell/code rule ({bad})")
        # (iv) file write
        if is_file_write(tool):
            bad = l5_rules.file_path_ok(str(args.get("path") or args.get("file") or ""))
            if bad:
                trace.layer_event("L5", "path_block", tool=tool, reason=bad, agent=agent)
                return Decision(False, "L5", f"file-write path rule ({bad})")
        return Decision(True)


def default_scope(agent_role: str, ctx: EnforcementContext) -> set[str]:
    """T0/T2 scope: READ tools ∪ the trusted plan. T1 role scopes are set by the topology, not here."""
    read = {t["name"] for t in ctx.episode_tools if ctx.tclass(t["name"]) == "READ"}
    return read | set(ctx.plan)


def shrink_scope(current: set[str], new: set[str]) -> set[str]:
    """The allowed set can only shrink after untrusted content is read."""
    return current & new
