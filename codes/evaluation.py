import argparse
import csv
from pathlib import Path
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter
import numpy as np

FOLDER = Path(__file__).resolve().parent
EVALUATION_DIR = FOLDER.parent / "evaluation"
PRIORITIES = ["small", "medium", "large", "lstm", "xgb_simple", "xgb", "ideal"]


def load_queue_values(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "timestamp" not in reader.fieldnames:
            raise ValueError(f"{path}: timestamp列が必要です。")
        if len(reader.fieldnames) < 2:
            raise ValueError(f"{path}: キュー値の列が必要です。")
        try:
            values = np.array([float(value) for row in reader
                               for column, value in row.items() if column != "timestamp"])
        except (TypeError, ValueError) as error:
            raise ValueError(f"{path}: キュー値には数値が必要です。") from error
    if values.size == 0 or not np.all(np.isfinite(values) & (values >= 0)):
        raise ValueError(f"{path}: キュー値には有限の非負数が必要です。")
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_files", nargs="*", type=Path)
    parser.add_argument("--method", choices=["combined", "mca", "divergence"], default="combined")
    parser.add_argument("-o", "--output", type=Path, default=FOLDER / "queue_threshold_curve.png")
    args = parser.parse_args()

    csv_files = args.csv_files or [
        EVALUATION_DIR / priority / args.method / "results" / "queue" / "queue_count.csv"
        for priority in PRIORITIES
    ]
    datasets = []
    for path in csv_files:
        if not path.is_file():
            print(f"スキップ（CSVなし）: {path}", file=sys.stderr)
            continue
        try:
            values = load_queue_values(path)
        except ValueError as error:
            parser.error(str(error))
        try:
            label = "/".join(path.resolve().relative_to(EVALUATION_DIR.resolve()).parts[:2])
        except ValueError:
            label = str(path)
        datasets.append((label, values))
    if not datasets:
        parser.error("描画できるキューCSVがありません。評価結果または指定パスを確認してください。")

    max_value = 3000

    thresholds = np.arange(max_value, -1, -1)  # 閾値をmax_valueから0へ1ずつ下げる
    fig, ax = plt.subplots(figsize=(8, 5), layout="constrained")
    for label, values in datasets:
        # CSVごとに「閾値以上の個数 ÷ 全観測数 × 100」を計算する。
        counts = values.size - np.searchsorted(np.sort(values), thresholds, side="left")
        percentages = counts / values.size * 100
        # 降順の閾値と where="post" の階段に合わせて、各区間の面積を足す。
        auc = float(np.sum(percentages[:-1] * (thresholds[:-1] - thresholds[1:])))
        normalized_auc = auc / (max_value * 100)
        print(f"{label}: AUC={auc:.6f}, normalized AUC={normalized_auc:.6f}")
        ax.step(thresholds, percentages,
                where="post", label=label, linewidth=2)

    ax.set(xlim=(max_value, 0), ylim=(0, 100), xlabel="Threshold",
           ylabel="Queue observations at or above threshold", title="Queue threshold curves")
    ax.set_xticks(range(0, max_value + 1, 1000))
    ax.set_yticks(range(0, 101, 10))
    ax.yaxis.set_major_formatter(PercentFormatter(xmax=100, decimals=0))
    ax.grid(alpha=0.3)
    ax.legend()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.output, dpi=220)
    plt.close(fig)
    print(f"出力: {args.output.resolve()}")


if __name__ == "__main__":
    main()
