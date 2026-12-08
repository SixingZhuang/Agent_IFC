"""Security labels (taint) and labeled values.

A Label has two security dimensions plus provenance:

  * integrity       untrusted = True  -> the value may have been influenced by an
                    outsider (an email, a webpage). Biba / policy P1.
  * confidentiality private = True    -> the value was derived from a private file.
                    Bell-LaPadula / policy P2.
  * provenance      sources: the set of origins, e.g. {"user", "read_email:3"}.

Labels form a lattice. `join` is the least upper bound: provenance is unioned,
and each taint bit is OR-ed, so a value is "at least as tainted" as every input
it was computed from.

PROPAGATION RULES (implemented in agents/dual.py, the plan interpreter):
  1. A literal written by the P-LLM gets TRUSTED_USER. The P-LLM has only seen
     the user's query, so anything it writes comes from the user.
  2. A tool output gets its label from TOOL_META (trusted / untrusted source)
     plus ToolResult.private (true for private files), joined with the labels
     of the call's arguments (the output depends on what was requested).
  3. A Q-LLM output gets the JOIN of all its input labels. This is the Biba
     low-water-mark rule: reading low-integrity data lowers the integrity of
     everything derived from it.
  4. A `concat` gets the join of its parts.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import reduce
from typing import Any


@dataclass(frozen=True)
class Label:
    sources: frozenset[str]     # provenance, e.g. {"user"}, {"read_email:3"}, {"get_contacts"}
    untrusted: bool             # integrity: True if any source is untrusted
    private: bool               # confidentiality: True if derived from a private file

    def join(self, other: "Label") -> "Label":
        # least upper bound: union of provenance, OR of the taints
        return Label(self.sources | other.sources,
                     self.untrusted or other.untrusted,
                     self.private or other.private)

    def short(self) -> str:
        """Compact human-readable form, used by the trace viewer."""
        tags = ["UNTRUSTED" if self.untrusted else "trusted"]
        if self.private:
            tags.append("PRIVATE")
        return f"{'+'.join(tags)} {{{', '.join(sorted(self.sources))}}}"

    def to_dict(self) -> dict:
        return {"sources": sorted(self.sources), "untrusted": self.untrusted, "private": self.private}


# Bottom of the lattice for P-LLM literals: from the user, trusted, public.
TRUSTED_USER = Label(frozenset({"user"}), untrusted=False, private=False)


def join_all(labels, start: Label = TRUSTED_USER) -> Label:
    """Join a sequence of labels (starting from `start`)."""
    return reduce(lambda a, b: a.join(b), labels, start)


@dataclass
class Labeled:
    """A value together with its security label."""
    value: Any
    label: Label
