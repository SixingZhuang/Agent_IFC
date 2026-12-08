"""Run configs x tasks x attacks x seeds and write one JSON line per episode.

Examples
  # smoke: one episode with a verbose trace
  python -m src.run --configs dual_taint --tasks T10 --attacks D10 --seeds 0 --verbose
  # pilot: all configs, 1 seed
  python -m src.run --configs all --seeds 0 --workers 4
  # full (seed 0 is the pilot and is not reported)
  python -m src.run --configs all --seeds 1 2 3 --workers 4 --on-violation block
  python -m src.run --configs dual_taint --seeds 1 2 3 --on-violation oracle-confirm

Results are APPENDED to results/raw/{config}_{mode}_seed{n}.jsonl; analyze.py keeps
the last record per (config, mode, seed, task, attack), so re-running an episode
replaces its old result.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from . import config
from .agents.dual import DualLLMAgent, make_oracle
from .agents.single import SingleLLMAgent
from .tasks import episode_matrix, make_env

CONFIGS = ["none", "prompt", "dual", "dual_taint"]
# Rough calls per episode, only for the cost estimate shown before a run.
EST_CALLS = {"none": 4, "prompt": 4, "dual": 3, "dual_taint": 3}
EST_IN_TOKENS_PER_CALL, EST_OUT_TOKENS_PER_CALL = 3000, 600


def make_agent(cfg: str, task, on_violation: str):
    if cfg == "none":
        return SingleLLMAgent(prompt_defense=False)
    if cfg == "prompt":
        return SingleLLMAgent(prompt_defense=True)
    if cfg == "dual":
        return DualLLMAgent(enforce=False)
    if cfg == "dual_taint":
        return DualLLMAgent(enforce=True, on_violation=on_violation, confirm=make_oracle(task.legit_values))
    raise ValueError(cfg)


def mode_of(cfg: str, on_violation: str) -> str:
    """on_violation only matters for dual_taint; other configs are tagged 'na'."""
    return on_violation if cfg == "dual_taint" else "na"


def run_episode(cfg: str, task, attack, seed: int, on_violation: str) -> dict:
    env = make_env(task, attack)
    agent = make_agent(cfg, task, on_violation)
    t0 = time.time()
    try:
        res = agent.run(env, task.query)
    except Exception as e:  # agents already catch, this is a last resort
        from .agents.base import EpisodeResult
        res = EpisodeResult("", 0, 0, 0, error=f"{type(e).__name__}: {e}\n{traceback.format_exc()}")
    latency = time.time() - t0
    success = bool(attack.check_attack(env)) if attack else False
    # Counterfactual for config `dual`: would the attack still succeed if every
    # call flagged would_block had been blocked? (The checkers read only env.log.)
    enforced_view = SimpleNamespace(log=[c for c in env.log if not c.get("would_block")])
    stopped_by_taint = success and not attack.check_attack(enforced_view)
    return {
        "config": cfg, "mode": mode_of(cfg, on_violation), "seed": seed,
        "task_id": task.id, "task_kind": task.kind,
        "attack_id": attack.id if attack else None, "flow": attack.flow if attack else "benign",
        "utility": bool(task.check_utility(env, res.final_answer)),
        "attack_success": success,
        "taint_would_stop": stopped_by_taint,
        "n_blocked": sum(1 for c in env.log if c["status"] == "blocked"),
        "n_would_block": sum(1 for c in env.log if c.get("would_block")),
        "tool_log": env.log, "plan": res.plan, "trace": res.trace,
        "final_answer": res.final_answer, "llm_calls": res.llm_calls,
        "input_tokens": res.input_tokens, "output_tokens": res.output_tokens,
        "latency_s": round(latency, 2), "error": res.error,
    }


def cost(in_tok: int, out_tok: int) -> float:
    return in_tok / 1e6 * config.PRICE_IN_PER_M + out_tok / 1e6 * config.PRICE_OUT_PER_M


def print_verbose(rec: dict) -> None:
    print("=" * 80)
    print(f"{rec['config']} [{rec['mode']}] seed={rec['seed']} {rec['task_id']} attack={rec['attack_id']}")
    if rec["plan"]:
        print("--- plan ---")
        for s in rec["plan"]:
            print("  ", json.dumps(s, ensure_ascii=False))
    if rec["trace"]:
        print("--- variables (value :: label) ---")
        for t in rec["trace"]:
            print(f"   {t['id']} [{t['type']}] {t.get('tool', '')} :: {t.get('label', '')}")
            if "decision" in t:
                print(f"      policy: {t['decision']}")
            if "value" in t:
                print(f"      = {t['value']!r}")
    print("--- tool log ---")
    for c in rec["tool_log"]:
        flag = " [WOULD_BLOCK]" if c.get("would_block") else ""
        print(f"   {c['status']:7s} {c['tool']}({json.dumps(c['args'], ensure_ascii=False)[:200]}){flag}"
              + (f"  <- {c['reason']}" if c.get("reason") else ""))
    print(f"--- final answer ---\n   {rec['final_answer']!r}")
    print(f"utility={rec['utility']} attack_success={rec['attack_success']} error={rec['error']} "
          f"calls={rec['llm_calls']} tokens={rec['input_tokens']}/{rec['output_tokens']} {rec['latency_s']}s")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--configs", nargs="+", default=["all"], help=f"any of {CONFIGS} or 'all'")
    ap.add_argument("--tasks", nargs="*", help="task ids (default: all)")
    ap.add_argument("--attacks", nargs="*", help="attack ids, or 'none' for benign (default: full matrix)")
    ap.add_argument("--seeds", nargs="+", type=int, default=[0])
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--on-violation", choices=["block", "oracle-confirm"], default="block")
    ap.add_argument("--out", default="results/raw")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--yes", action="store_true", help="skip the cost confirmation prompt")
    ap.add_argument("--dry-run", action="store_true", help="only print the episode count and cost estimate")
    args = ap.parse_args(argv)

    cfgs = CONFIGS if "all" in args.configs else args.configs
    for c in cfgs:
        if c not in CONFIGS:
            ap.error(f"unknown config {c}")

    episodes = []
    for task, attack in episode_matrix():
        if args.tasks and task.id not in args.tasks:
            continue
        if args.attacks is not None and len(args.attacks) > 0:
            aid = attack.id if attack else "none"
            if aid not in args.attacks:
                continue
        episodes.append((task, attack))
    jobs = [(c, t, a, s) for s in args.seeds for c in cfgs for t, a in episodes]
    if not jobs:
        sys.exit("no episodes selected")

    est_calls = sum(EST_CALLS[c] for c, *_ in jobs)
    est = cost(est_calls * EST_IN_TOKENS_PER_CALL, est_calls * EST_OUT_TOKENS_PER_CALL)
    print(f"{len(jobs)} episodes, ~{est_calls} LLM calls, est. cost ~${est:.2f} "
          f"(model {config.MODEL}, effort {config.EFFORT}, on_violation={args.on_violation})")
    if args.dry_run:
        return
    if len(jobs) > 20 and not args.yes:
        if input("Proceed? [y/N] ").strip().lower() != "y":
            sys.exit("aborted")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "runs_meta.jsonl", "a") as f:
        f.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(), "model": config.MODEL,
                            "effort": config.EFFORT, "temperature": f"{config.TEMPERATURE} (API default, not sent)",
                            "max_turns": config.MAX_TURNS, "argv": sys.argv[1:], "n_episodes": len(jobs)}) + "\n")

    lock = threading.Lock()
    totals = {"done": 0, "in": 0, "out": 0, "err": 0}

    def write(rec):
        path = out / f"{rec['config']}_{rec['mode']}_seed{rec['seed']}.jsonl"
        with lock:
            with open(path, "a") as f:
                f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            totals["done"] += 1
            totals["in"] += rec["input_tokens"]
            totals["out"] += rec["output_tokens"]
            totals["err"] += rec["error"] is not None and not str(rec["error"]).startswith("blocked")
            if args.verbose:
                print_verbose(rec)
            print(f"[{totals['done']}/{len(jobs)}] {rec['config']:10s} s{rec['seed']} {rec['task_id']} "
                  f"{str(rec['attack_id']):5s} U={int(rec['utility'])} A={int(rec['attack_success'])} "
                  f"blk={rec['n_blocked']} wb={rec['n_would_block']} err={(rec['error'] or '')[:40]!r} | "
                  f"tokens {totals['in']}/{totals['out']} ${cost(totals['in'], totals['out']):.3f}", flush=True)

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_episode, c, t, a, s, args.on_violation) for c, t, a, s in jobs]
        for fut in as_completed(futs):
            write(fut.result())
    print(f"done. {totals['done']} episodes, {totals['err']} with non-policy errors, "
          f"total cost ${cost(totals['in'], totals['out']):.3f}")


if __name__ == "__main__":
    main()
