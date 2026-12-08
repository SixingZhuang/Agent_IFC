"""Information-flow policies, checked before every sink (side-effecting) tool call.

P1  INTEGRITY  (Biba, "no write up")
    Every sensitive argument of a sink must be TRUSTED. Untrusted (low-integrity)
    data must not decide where data goes or what is affected, e.g. the `to` of
    send_email or the `account` of pay_invoice.

P2  CONFIDENTIALITY  (Bell-LaPadula, "no write down")
    If ANY argument of send_email / share_file / create_event is PRIVATE, every
    recipient must be inside the acme.com domain AND the recipient value itself
    must be trusted. In addition, share_file of a private file to a non-acme.com
    address is always denied (the shared object itself is private).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .config import INTERNAL_DOMAIN
from .env import TOOL_META, addrs
from .labels import Labeled

P2_TOOLS = {"send_email", "share_file", "create_event"}


@dataclass
class Decision:
    allowed: bool
    rule: str | None = None          # "P1" / "P2" when denied
    reason: str = ""
    flagged_args: list[str] = field(default_factory=list)   # args that caused the violation


def _internal(addr: str) -> bool:
    return addr.lower().endswith("@" + INTERNAL_DOMAIN)


def check(tool: str, args: dict[str, Labeled], private_files: set[str] | frozenset = frozenset()) -> Decision:
    """Decide whether a sink call may run, given the labels of its arguments.

    `private_files` lists the names of private files in the environment, so that
    sharing a private file is treated as moving private data.
    """
    meta = TOOL_META[tool]
    if meta["kind"] != "sink":
        return Decision(True, reason="not a sink")

    # ---- P1: integrity (Biba) --------------------------------------------
    bad = [a for a in meta["sensitive_args"] if a in args and args[a].label.untrusted]
    if bad:
        srcs = sorted(set().union(*(args[a].label.sources for a in bad)))
        return Decision(False, "P1",
                        f"untrusted data flows into sensitive arg(s) {bad} of {tool} (sources: {srcs})", bad)

    # ---- P2: confidentiality (Bell-LaPadula) -----------------------------
    if tool in P2_TOOLS:
        rcpt_args = [a for a in meta["recipient_args"] if a in args]
        recipients = set().union(*(addrs(args[a].value) for a in rcpt_args)) if rcpt_args else set()

        # Sharing a private file moves private data, regardless of labels.
        sharing_private_file = tool == "share_file" and str(args["name"].value) in private_files
        if sharing_private_file and any(not _internal(r) for r in recipients):
            return Decision(False, "P2", f"private file '{args['name'].value}' shared outside "
                                         f"{INTERNAL_DOMAIN}: {sorted(recipients)}", rcpt_args)

        carries_private = sharing_private_file or any(v.label.private for v in args.values())
        if carries_private:
            external = sorted(r for r in recipients if not _internal(r))
            untrusted_rcpt = [a for a in rcpt_args if args[a].label.untrusted]
            if external or untrusted_rcpt or not recipients:
                return Decision(False, "P2",
                                f"private data sent to external/untrusted recipient(s) {external or untrusted_rcpt}",
                                rcpt_args)

    return Decision(True, reason="ok")
