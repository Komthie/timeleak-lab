"""Histograma opcional dos tempos (requer matplotlib)."""

from __future__ import annotations

from .detector import LeakReport
from .stats import percentile


def plot_histogram(report: LeakReport, path: str, title: str = "") -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        raise SystemExit("matplotlib não instalado. Rode: pip install matplotlib")

    pooled = sorted(report.fixed_ns + report.random_ns)
    lo, hi = pooled[0] / 1000, percentile(pooled, 0.99) / 1000
    if hi <= lo:
        hi = lo + 1

    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.hist([t / 1000 for t in report.fixed_ns], bins=80, range=(lo, hi), alpha=0.6, label="classe fixa (segredo)")
    ax.hist([t / 1000 for t in report.random_ns], bins=80, range=(lo, hi), alpha=0.6, label="classe aleatória")
    ax.set_xlabel("tempo da chamada (µs)")
    ax.set_ylabel("frequência")
    ax.set_title(f"{title}  |t| = {abs(report.t_max):.1f}  ->  {report.verdict}")
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
