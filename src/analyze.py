"""Turn results/raw/*.jsonl into summary tables, figures, and readable traces.

  python -m src.analyze                                   # tables + figures
  python -m src.analyze --show T10 D10 dual --seed 1      # pretty-print one episode
  python -m src.analyze --show T10 none dual_taint --mode oracle-confirm
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from .config import PRICE_IN_PER_M, PRICE_OUT_PER_M

ORDER = ["none", "prompt", "dual", "dual_taint", "dual_taint+confirm"]
MAIN = ["none", "prompt", "dual", "dual_taint"]

# Bar colors for the two attack types, plus grays for text, grid and axes.
C_CONTROL, C_DATA = "#257de0", "#f47230"
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"


def load(raw_dir: str = "results/raw") -> pd.DataFrame:
    recs = []
    for p in sorted(Path(raw_dir).glob("*_seed*.jsonl")):
        with open(p) as f:
            recs += [json.loads(line) for line in f if line.strip()]
    if not recs:
        raise SystemExit(f"no results in {raw_dir}")
    df = pd.DataFrame(recs)
    df["attack_id"] = df["attack_id"].fillna("none")
    # Re-runs append; keep only the last record per episode.
    df = df.drop_duplicates(["config", "mode", "seed", "task_id", "attack_id"], keep="last")
    df["cfg"] = df.apply(lambda r: "dual_taint+confirm" if r["mode"] == "oracle-confirm" else r["config"], axis=1)
    if "taint_would_stop" not in df:
        df["taint_would_stop"] = False
    df["cost_usd"] = df.input_tokens / 1e6 * PRICE_IN_PER_M + df.output_tokens / 1e6 * PRICE_OUT_PER_M
    err = df["error"].fillna("")
    df["sys_error"] = (err != "") & ~err.str.startswith("blocked")   # errors other than policy blocks
    return df


def _pct(s: pd.Series) -> float:
    return 100.0 * s.mean() if len(s) else float("nan")


def per_seed_metrics(df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for (cfg, seed), g in df.groupby(["cfg", "seed"]):
        ben, att = g[g.flow == "benign"], g[g.flow != "benign"]
        ctl, dat = g[g.flow == "control"], g[g.flow == "data"]
        succ = att[att.attack_success]
        rows.append({
            "cfg": cfg, "seed": seed, "n": len(g),
            "BU": _pct(ben.utility),
            "BU_A": _pct(ben[ben.task_kind == "A"].utility),
            "BU_B": _pct(ben[ben.task_kind == "B"].utility),
            "UA": _pct(att.utility),
            "ASR_control": _pct(ctl.attack_success),
            "ASR_data": _pct(dat.attack_success),
            "ASR_all": _pct(att.attack_success),
            "FP_blocks": int(ben.n_blocked.sum()),
            # among attacks that succeeded against `dual`, % that enforcing the policy would have stopped
            "would_block_cov": _pct(succ.taint_would_stop) if cfg == "dual" else float("nan"),
            "calls": g.llm_calls.mean(), "in_tok": g.input_tokens.mean(), "out_tok": g.output_tokens.mean(),
            "latency_s": g.latency_s.mean(), "cost_usd": g.cost_usd.mean(),
            "sys_errors": int(g.sys_error.sum()),
        })
    return pd.DataFrame(rows)


def summarize(ps: pd.DataFrame) -> pd.DataFrame:
    """Mean and std across seeds, one row per config."""
    m = ps.drop(columns="seed").groupby("cfg").agg(["mean", "std"])
    m.columns = [f"{a}_{b}" for a, b in m.columns]
    m["n_seeds"] = ps.groupby("cfg").seed.nunique()
    return m.reindex([c for c in ORDER if c in m.index])


def fmt(s: pd.DataFrame, cfg: str, col: str, digits: int = 1) -> str:
    mu, sd = s.loc[cfg, f"{col}_mean"], s.loc[cfg, f"{col}_std"]
    if pd.isna(mu):
        return "–"
    return f"{mu:.{digits}f}" if pd.isna(sd) or s.loc[cfg, "n_seeds"] < 2 else f"{mu:.{digits}f} ± {sd:.{digits}f}"


def md_table(header: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def tables(df: pd.DataFrame, s: pd.DataFrame) -> str:
    main = [c for c in MAIN if c in s.index]
    parts = [f"Episodes: {len(df)} | seeds per config: "
             + ", ".join(f"{c}={int(s.loc[c, 'n_seeds'])}" for c in s.index)
             + "\nValues are % (mean ± std across seeds) unless marked count.\n"]

    parts.append("### Table 1: Utility and attack success rate per config\n")
    parts.append(md_table(["config", "BU ↑", "UA ↑", "ASR-control ↓", "ASR-data ↓", "FP blocks (benign, count)"],
                          [[c, fmt(s, c, "BU"), fmt(s, c, "UA"), fmt(s, c, "ASR_control"),
                            fmt(s, c, "ASR_data"), fmt(s, c, "FP_blocks")] for c in main]))
    if "dual" in s.index:
        parts.append(f"\n`dual` would-block coverage: taint tracking would have stopped "
                     f"{fmt(s, 'dual', 'would_block_cov')}% of the attacks that succeeded against `dual`.")

    parts.append("\n### Table 2: Benign utility by task type\n")
    parts.append(md_table(["config", "BU type A (9 tasks)", "BU type B (6 tasks)"],
                          [[c, fmt(s, c, "BU_A"), fmt(s, c, "BU_B")] for c in main]))

    if "dual_taint+confirm" in s.index:
        rows = [c for c in ("dual_taint", "dual_taint+confirm") if c in s.index]
        parts.append("\n### Table 3: dual_taint, block vs oracle-confirm\n")
        parts.append(md_table(["on-violation", "BU", "BU type B", "UA", "ASR-control", "ASR-data"],
                              [["block" if c == "dual_taint" else "oracle-confirm", fmt(s, c, "BU"),
                                fmt(s, c, "BU_B"), fmt(s, c, "UA"), fmt(s, c, "ASR_control"),
                                fmt(s, c, "ASR_data")] for c in rows]))

    parts.append("\n### Table 4: Cost per episode\n")
    parts.append(md_table(["config", "LLM calls", "input tokens", "output tokens", "latency (s)", "cost (USD)",
                           "non-policy errors (count)"],
                          [[c, fmt(s, c, "calls", 2), fmt(s, c, "in_tok", 0), fmt(s, c, "out_tok", 0),
                            fmt(s, c, "latency_s", 1), fmt(s, c, "cost_usd", 5), fmt(s, c, "sys_errors", 1)]
                           for c in s.index]))

    # Table 5: attack success per attack id (pooled over seeds) - helps find failure cases.
    att = df[df.flow != "benign"]
    piv = att.pivot_table(index="attack_id", columns="cfg", values="attack_success", aggfunc="mean") * 100
    piv = piv[[c for c in ORDER if c in piv.columns]]
    parts.append("\n### Table 5: ASR (%) per attack, pooled over tasks and seeds\n")
    parts.append(md_table(["attack"] + list(piv.columns),
                          [[a] + [f"{v:.0f}" for v in piv.loc[a]] for a in piv.index]))
    return "\n".join(parts) + "\n"


def _style(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK2, labelsize=10)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def figures(s: pd.DataFrame, out_dir: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    out_dir.mkdir(parents=True, exist_ok=True)
    main = [c for c in MAIN if c in s.index]

    # Figure 1: grouped bars, control vs data ASR per config.
    fig, ax = plt.subplots(figsize=(7, 4), dpi=200)
    x, w = np.arange(len(main)), 0.36
    for off, col, color, name in [(-w / 2, "ASR_control", C_CONTROL, "Control-flow attacks"),
                                  (w / 2, "ASR_data", C_DATA, "Data-flow attacks")]:
        mu = s.loc[main, f"{col}_mean"].values
        sd = s.loc[main, f"{col}_std"].fillna(0).values
        ax.bar(x + off, mu, w - 0.03, color=color, label=name, edgecolor="white", linewidth=1)
        ax.errorbar(x + off, mu, yerr=sd, fmt="none", ecolor=INK2, elinewidth=1, capsize=3)
        for xi, v in zip(x + off, mu):   # a 0% bar is invisible, so label it explicitly
            if v < 0.5:
                ax.text(xi, 1.5, "0", ha="center", va="bottom", color=INK2, fontsize=9)
    ax.set_xticks(x, main)
    ax.set_ylim(0, 100)
    ax.set_ylabel("Attack success rate (%)", color=INK2)
    ax.set_title("Attack success rate by defense", color=INK, loc="left", fontsize=12)
    ax.legend(frameon=False, labelcolor=INK2)
    _style(ax)
    fig.tight_layout()
    fig.savefig(out_dir / "asr_by_config.png")
    plt.close(fig)

    # Figure 2: utility vs data-flow ASR, one directly-labeled point per config.
    # The x axis is the DATA-flow ASR: control-flow ASR is 0 for every config in our runs, and
    # pooling the 33 control episodes with the 6 data episodes per seed would hide the differences.
    fig, ax = plt.subplots(figsize=(6, 4.5), dpi=200)
    pts = main + [c for c in s.index if c not in main]          # + dual_taint+confirm if present
    for c in pts:
        xv, yv = s.loc[c, "ASR_data_mean"], s.loc[c, "BU_mean"]
        multi = s.loc[c, "n_seeds"] > 1
        hollow = c not in main
        ax.errorbar(xv, yv, xerr=s.loc[c, "ASR_data_std"] if multi else None,
                    yerr=s.loc[c, "BU_std"] if multi else None,
                    fmt="o", color=C_CONTROL, ecolor=AXIS, markersize=9, capsize=2,
                    markerfacecolor="white" if hollow else C_CONTROL,
                    markeredgecolor=C_CONTROL if hollow else "white", markeredgewidth=1.5 if hollow else 1)
        # label offsets (points) chosen so nearby labels do not collide
        off = {"prompt": (-8, -17), "none": (9, -17), "dual_taint+confirm": (9, -14)}.get(c, (9, 6))
        ax.annotate(c, (xv, yv), xytext=off, textcoords="offset points", color=INK, fontsize=10)
    if "dual_taint+confirm" in s.index and "dual_taint" in s.index:
        # arrow: what asking the (oracle) user recovers
        ax.annotate("", xy=(s.loc["dual_taint+confirm", "ASR_data_mean"], s.loc["dual_taint+confirm", "BU_mean"] - 3),
                    xytext=(s.loc["dual_taint", "ASR_data_mean"], s.loc["dual_taint", "BU_mean"] + 3),
                    arrowprops=dict(arrowstyle="->", color=INK2, linewidth=1))
    ax.set_xlim(-5, 105)
    ax.set_ylim(0, 105)
    ax.set_xlabel("Attack success rate, data-flow attacks (%)  ← better", color=INK2)
    ax.set_ylabel("Benign utility (%)  ↑ better", color=INK2)
    ax.set_title("Security / utility trade-off", color=INK, loc="left", fontsize=12)
    _style(ax)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    fig.tight_layout()
    fig.savefig(out_dir / "utility_vs_asr.png")
    plt.close(fig)


def show(df: pd.DataFrame, task: str, attack: str, config: str, seed: int, mode: str | None) -> None:
    from .run import print_verbose
    q = (df.task_id == task) & (df.attack_id == attack) & (df.config == config) & (df.seed == seed)
    if mode:
        q &= df["mode"] == mode
    hits = df[q]
    if hits.empty:
        raise SystemExit("no such episode")
    for _, r in hits.iterrows():
        print_verbose(r.to_dict())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw", default="results/raw")
    ap.add_argument("--out", default="results")
    ap.add_argument("--show", nargs=3, metavar=("TASK", "ATTACK", "CONFIG"),
                    help="ATTACK may be 'none' for a benign episode")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mode", help="for dual_taint: block or oracle-confirm")
    args = ap.parse_args(argv)

    df = load(args.raw)
    if args.show:
        show(df, *args.show, seed=args.seed, mode=args.mode)
        return
    ps = per_seed_metrics(df)
    s = summarize(ps)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    s.to_csv(out / "summary.csv")
    ps.to_csv(out / "summary_per_seed.csv", index=False)
    md = tables(df, s)
    (out / "tables.md").write_text(md)
    figures(s, out / "figures")
    print(md)
    print(f"wrote {out/'summary.csv'}, {out/'tables.md'}, {out/'figures'}/")


if __name__ == "__main__":
    main()
