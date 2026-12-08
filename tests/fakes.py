"""A fake LLM that returns canned responses, so the interpreter can be tested
without API calls."""
from types import SimpleNamespace as NS


class FakeLLM:
    def __init__(self, plan_steps=None, q_answers=None, single_script=None):
        """plan_steps: steps returned by the P-LLM's submit_plan call.
        q_answers: list of strings returned by successive Q-LLM calls.
        single_script: list of responses (each a list of blocks) for the single agent."""
        self.plan_steps = plan_steps
        self.q_answers = list(q_answers or [])
        self.single_script = list(single_script or [])
        self.calls = self.input_tokens = self.output_tokens = 0
        self.requests = []

    def __call__(self):           # used as llm_factory
        return self

    def call(self, **kw):
        self.calls += 1
        self.input_tokens += 10
        self.output_tokens += 5
        self.requests.append(kw)
        tools = kw.get("tools") or []
        if any(t["name"] == "submit_plan" for t in tools):
            block = NS(type="tool_use", name="submit_plan", id="tu_plan", input={"steps": self.plan_steps})
            return NS(content=[block], stop_reason="tool_use")
        if self.single_script:
            blocks = self.single_script.pop(0)
            stop = "tool_use" if any(b.type == "tool_use" for b in blocks) else "end_turn"
            return NS(content=blocks, stop_reason=stop)
        return NS(content=[NS(type="text", text=self.q_answers.pop(0))], stop_reason="end_turn")


def tool_use(name, inp, id="tu1"):
    return NS(type="tool_use", name=name, input=inp, id=id)


def text(t):
    return NS(type="text", text=t)
