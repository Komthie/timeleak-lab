"""Gera as imagens do README a partir de execuções REAIS do projeto.

Uso (na raiz do repositório):
    pip install matplotlib
    python docs/make_figures.py
"""

import contextlib
import io
import random
import secrets
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from timeleak.cli import ALPHABET, main
from timeleak.detector import detect_leak
from timeleak.plot import plot_histogram
from timeleak.targets import build_targets

OUT = ROOT / "docs" / "images"
OUT.mkdir(parents=True, exist_ok=True)

BG, FG, DIM = "#0d1117", "#e6edf3", "#8b949e"
BLUE, ORANGE, GREEN = "#58a6ff", "#f78166", "#3fb950"


def histograms(targets):
    for name in ("loop", "hmac"):
        secret = bytes(secrets.choice(ALPHABET) for _ in range(8))
        report = detect_leak(targets[name].check, secret, samples=20000)
        plot_histogram(report, str(OUT / f"hist-{name}.png"), title=name)
        print(f"hist-{name}.png  |t|={abs(report.t_max):.1f}  {report.verdict}")
    return report


def attack_position_one(targets):
    secret = bytes(secrets.choice(ALPHABET) for _ in range(8))
    check = targets["loop"].check
    now = time.perf_counter_ns
    rng = random.Random(1)
    order, pad = list(ALPHABET), b"\x00" * 7
    samples = {c: [] for c in ALPHABET}
    for _ in range(150):
        rng.shuffle(order)
        for c in order:
            guess = bytes([c]) + pad
            t0 = now()
            check(secret, guess)
            samples[c].append(now() - t0)
    med = {c: statistics.median(v) / 1000 for c, v in samples.items()}
    right = secret[0]
    others = statistics.median(v for c, v in med.items() if c != right)

    fig, ax = plt.subplots(figsize=(9, 4.5), facecolor=BG)
    ax.set_facecolor(BG)
    chars = sorted(ALPHABET)
    colors = [ORANGE if c == right else BLUE for c in chars]
    ax.bar([chr(c) for c in chars], [med[c] for c in chars], color=colors)
    ax.set_xlabel("candidato para o 1º byte", color=FG)
    ax.set_ylabel("mediana do tempo (µs)", color=FG)
    ax.set_title(
        f"Ataque, posição 1: o byte certo ('{chr(right)}') leva ~{med[right] - others:.1f} µs a mais",
        color=FG,
    )
    ax.tick_params(colors=FG)
    for s in ax.spines.values():
        s.set_color(DIM)
    fig.tight_layout()
    fig.savefig(OUT / "attack-position1.png", dpi=150, facecolor=BG)
    plt.close(fig)
    print("attack-position1.png")


def terminal_screenshot():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main(["demo", "--seed", "7"])
    lines = ["$ python -m timeleak demo", ""] + buf.getvalue().rstrip().splitlines()
    cols = max(len(l) for l in lines)
    w, h = cols * 0.0835 + 0.7, len(lines) * 0.195 + 1.0
    fig = plt.figure(figsize=(w, h), facecolor=BG)
    for i, color in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        fig.patches.append(plt.Circle((0.02 + i * 0.018, 1 - 0.28 / h), 0.006, transform=fig.transFigure, color=color))
    fig.text(0.02, 1 - 0.6 / h, "\n".join(lines), family="monospace", fontsize=10, color=FG, va="top", linespacing=1.4)
    fig.savefig(OUT / "demo-terminal.png", dpi=150, facecolor=BG)
    plt.close(fig)
    print("demo-terminal.png")


def banner(report):
    from timeleak.stats import percentile

    fig = plt.figure(figsize=(12.8, 6.4), facecolor=BG)
    pooled = sorted(report.fixed_ns + report.random_ns)
    lo, hi = pooled[0] / 1000, percentile(pooled, 0.97) / 1000
    ax = fig.add_axes([0.66, 0.22, 0.30, 0.56], facecolor=BG)
    ax.hist([t / 1000 for t in report.random_ns], bins=30, range=(lo, hi), color=BLUE, alpha=0.9)
    ax.hist([t / 1000 for t in report.fixed_ns], bins=30, range=(lo, hi), color=ORANGE, alpha=0.9)
    ax.axis("off")
    fig.text(0.06, 0.62, "TimeLeak Lab", fontsize=54, fontweight="bold", color=FG)
    fig.text(0.06, 0.50, "Detecte e entenda vazamentos de tempo\n(timing side-channels)", fontsize=22, color=BLUE, va="top")
    fig.text(0.06, 0.24, "Python  \u00b7  zero depend\u00eancias\ndetector estat\u00edstico + ataque did\u00e1tico", fontsize=15, color=DIM, va="top", linespacing=1.6)
    fig.savefig(OUT / "banner.png", dpi=100, facecolor=BG)  # 1280x640: tamanho do social preview do GitHub
    plt.close(fig)
    print("banner.png (1280x640)")


if __name__ == "__main__":
    targets = build_targets(2000)
    loop_report = detect_leak(targets["loop"].check, b"s3cr3t42", samples=20000)
    histograms(targets)
    attack_position_one(targets)
    terminal_screenshot()
    banner(loop_report)
