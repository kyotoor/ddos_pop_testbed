import argparse
import csv
from datetime import datetime
from pathlib import Path
import sys
import config
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from matplotlib.ticker import MaxNLocator, PercentFormatter
import numpy as np

FOLDER = Path(__file__).resolve().parent
EVALUATION_DIR = FOLDER.parent / "evaluation"
PRIORITIES = ["small", "medium", "large", "lstm", "xgb_simple", "xgb", "ideal"]
PREDICTION_PRIORITIES = [*PRIORITIES, "order"]
METHODS = ["combined", "mca", "divergence"]
# 比較図の設定（ここを書き換えて調整する）
QUEUE_Y_MAX = config.QUEUE_Y_MAX  # Y軸の上限
QUEUE_THRESHOLDS = config.QUEUE_THRESHOLDS  # 赤い閾値線・超過回数の集計対象。() で両方無効

QUEUE_PANELS = [
    ("small", "Small Window Size"),
    ("medium", "Medium Window Size"),
    ("large", "Large Window Size"),
    ("lstm", "LSTM"),
    ("xgb_simple", "XGBRanker"),
    ("xgb", "XGBRanker + STL Component (Proposal)"),
]


def print_table(title, headers, rows, *, numeric_columns=(), note=None):
    rows = [tuple(str(value) for value in row) for row in rows]
    widths = [max([len(header), *(len(row[index]) for row in rows)])
              for index, header in enumerate(headers)]

    def format_row(row):
        return "  ".join(
            value.rjust(width) if index in numeric_columns else value.ljust(width)
            for index, (value, width) in enumerate(zip(row, widths))
        ).rstrip()

    print(f"\n{title}")
    if note:
        print(note)
    print(format_row(headers))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print(format_row(row))


def load_queue_data(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "timestamp" not in reader.fieldnames:
            raise ValueError(f"{path}: a timestamp column is required.")
        if len(reader.fieldnames) < 2:
            raise ValueError(f"{path}: at least one queue-value column is required.")
        columns = [column for column in reader.fieldnames if column != "timestamp"]
        rows = list(reader)
        try:
            values = np.array([[float(row[column]) for column in columns] for row in rows])
        except (TypeError, ValueError) as error:
            raise ValueError(f"{path}: queue values must be numeric.") from error
    if values.size == 0 or not np.all(np.isfinite(values) & (values >= 0)):
        raise ValueError(f"{path}: queue values must be finite, non-negative numbers.")
    return [row["timestamp"] for row in rows], columns, values


def load_queue_values(path):
    return load_queue_data(path)[2].ravel()


def count_queue_excursions(values, threshold):
    """IPごとに、連続した閾値超過区間が閾値以下に戻った回数を数える。

    閾値と同じ値は超過に含めない。先頭から超過している区間も戻れば1回、
    末尾で超過中の区間は未完了なので数えない。
    """
    above = values > threshold
    return np.count_nonzero(above[:-1] & ~above[1:], axis=0)


def print_queue_excursions(datasets):
    thresholds = tuple(dict.fromkeys(QUEUE_THRESHOLDS))
    if not thresholds:
        return
    rows = []
    for label, values in datasets:
        # 合計はIP別回数の和。同時に複数IPが超過した場合はIPごとに数える。
        rows.append((label, *(
            f"{int(count_queue_excursions(values, threshold).sum()):,}"
            for threshold in thresholds
        )))
    print_table(
        "Completed queue excursions",
        ("Dataset", *(f"> {threshold:,g}" for threshold in thresholds)), rows,
        numeric_columns=range(1, len(thresholds) + 1),
        note="Counts are summed across IPs when the queue returns to <= threshold.",
    )


def load_prediction_counts(directory):
    """predictionの全IPの「総フロー数 検出フロー数」を合算する。"""
    paths = sorted(directory.glob("ip_*.txt"))
    if not paths:
        raise FileNotFoundError(f"{directory}: no prediction files found.")
    total = detected = 0
    for path in paths:
        try:
            flow_count, detected_count = map(int, path.read_text(encoding="utf-8-sig").split())
        except ValueError as error:
            raise ValueError(f"{path}: expected two integers: total flows and detected flows.") from error
        if not 0 <= detected_count <= flow_count:
            raise ValueError(f"{path}: expected 0 <= detected flows <= total flows.")
        total += flow_count
        detected += detected_count
    return total, detected


def print_prediction_recalls():
    # 現在の実験は攻撃フローのみ。pred=1が攻撃判定なので、
    # 全IPの検出数がTP、総フロー数から検出数を引いた値がFNとなる。
    rows = []
    for priority in PREDICTION_PRIORITIES:
        for method in METHODS:
            directory = EVALUATION_DIR / priority / method / "results" / "prediction"
            try:
                total, detected = load_prediction_counts(directory)
            except FileNotFoundError:
                rows.append((priority, method, "N/A", "N/A", "N/A", "N/A", "No prediction files"))
                continue
            if total == 0:
                rows.append((priority, method, "N/A", "N/A", "0", "0", "Total flows = 0"))
            else:
                recall = detected / total
                rows.append((priority, method, f"{recall:.6f}", f"{recall:.2%}",
                             f"{detected:,}", f"{total - detected:,}", "OK"))
    print_table(
        "Detection recall (all methods)",
        ("Priority", "Method", "Recall", "Recall (%)", "TP", "FN", "Status"), rows,
        numeric_columns=(2, 3, 4, 5),
        note="Recall = TP / (TP + FN); attack-only flow counts are summed across IPs.",
    )


def save_queue_comparison(method, output):
    if not np.isfinite(QUEUE_Y_MAX) or QUEUE_Y_MAX <= 0:
        raise ValueError("QUEUE_Y_MAX must be a finite, positive number.")
    if not all(np.isfinite(value) and value >= 0 for value in QUEUE_THRESHOLDS):
        raise ValueError("QUEUE_THRESHOLDS must contain finite, non-negative numbers.")
    datasets = {}
    for priority, _ in QUEUE_PANELS:
        path = EVALUATION_DIR / priority / method / "results" / "queue" / "queue_count.csv"
        if not path.is_file():
            print(f"Skipped (missing queue CSV): {path}", file=sys.stderr)
            continue
        timestamps, columns, values = load_queue_data(path)
        try:
            times = np.array([datetime.fromisoformat(timestamp) for timestamp in timestamps])
        except ValueError as error:
            raise ValueError(f"{path}: timestamps must be valid ISO date/time values.") from error
        order = np.argsort(times, kind="stable")
        datasets[priority] = (times[order], columns, values[order])
    if not datasets:
        print(f"Skipped queue comparison: no queue CSV files under {EVALUATION_DIR} "
              f"for method {method}.", file=sys.stderr)
        return
    print_queue_excursions([
        (f"{priority}/{method}", values) for priority, (_, _, values) in datasets.items()
    ])

    # IPごとの色を全パネルで統一し、凡例を図の下に一度だけ表示する。
    all_columns = sorted({column for _, columns, _ in datasets.values() for column in columns})
    colors = dict(zip(all_columns, plt.get_cmap("tab10")(np.arange(len(all_columns)) % 10)))
    with plt.rc_context({"font.family": "serif"}):
        fig, axes = plt.subplots(3, 2, figsize=(10, 9), sharey=True)
        handles = {}
        for ax, (priority, title) in zip(axes.flat, QUEUE_PANELS):
            if priority in datasets:
                times, columns, values = datasets[priority]
                for index, column in enumerate(columns):
                    label = f"192.168.100.{column}" if column.isdecimal() else column
                    line, = ax.plot(times, values[:, index], color=colors[column],
                                    linewidth=0.7, label=label)
                    handles[column] = line
            else:
                ax.text(0.5, 0.5, "No data", ha="center", va="center", transform=ax.transAxes)
            for threshold in QUEUE_THRESHOLDS:
                ax.axhline(threshold, color="red", linestyle="--", linewidth=1)
            ax.set(ylim=(0, QUEUE_Y_MAX), xlabel=title)
            ax.yaxis.set_major_locator(MaxNLocator(nbins=5, min_n_ticks=2))
            ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks=4, maxticks=8))
            ax.tick_params(axis="x", bottom=False, labelbottom=False)
            ax.tick_params(axis="y", labelsize=8)
            ax.grid(alpha=0.3)
        fig.supylabel("Queued Flows", x=0.015, fontsize=12)
        fig.legend([handles[column] for column in all_columns],
                   [handles[column].get_label() for column in all_columns],
                   title="IP", ncol=2, loc="lower center", fontsize=8, title_fontsize=9,
                   bbox_to_anchor=(0.5, 0.005))
        fig.subplots_adjust(left=0.08, right=0.99, top=0.99, bottom=0.19,
                            hspace=0.18, wspace=0.03)
        output.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(output, dpi=220)
        plt.close(fig)
    print(f"\nSaved queue comparison: {output.resolve()}")


def save_threshold_curve(datasets, output):
    max_value = 5000  # グラフの表示範囲のみ。
    auc_max_value = max(float(np.max(values)) for _, values in datasets)

    thresholds = np.arange(max_value, -1, -1)  # 閾値をmax_valueから0へ1ずつ下げる
    fig, ax = plt.subplots(figsize=(6, 6), layout="constrained")
    rows = []
    for label, values in datasets:
        # CSVごとに「閾値以上の個数 ÷ 全観測数 × 100」を計算する。
        counts = values.size - np.searchsorted(np.sort(values), thresholds, side="left")
        percentages = counts / values.size * 100
        # 非負のキュー長では、閾値0〜全域の超過率の積分は平均キュー長×100。
        # 表示範囲外も含め、全データ共通の最大値で正規化する。
        auc = float(np.mean(values)) * 100
        normalized_auc = auc / (auc_max_value * 100) if auc_max_value > 0 else 0.0
        rows.append((label, f"{auc:,.6f}", f"{normalized_auc:.6f}"))
        ax.step(thresholds, percentages,
                where="post", label=label, linewidth=2)

    print_table(
        "Queue threshold AUC", ("Dataset", "AUC", "Normalized AUC"), rows,
        numeric_columns=(1, 2),
        note=(f"Full AUC: thresholds 0 to {auc_max_value:,.6g}, percentages 0 to 100; "
              "independent of plot limits. Normalized by the shared maximum queue value x 100."),
    )
    ax.set(xlim=(max_value, 0), ylim=(0, 50), xlabel="Threshold",
           ylabel="Queue observations at or above threshold")
    ax.set_xticks(range(0, max_value + 1, 1000))
    ax.set_yticks(range(0, 51, 10))
    ax.yaxis.set_major_formatter(PercentFormatter(xmax=100, decimals=0))
    ax.grid(alpha=0.3)
    ax.legend(loc="upper left")
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output, dpi=220)
    plt.close(fig)
    print(f"\nSaved threshold curve: {output.resolve()}")


def main():
    global EVALUATION_DIR

    parser = argparse.ArgumentParser(description="Create queue plots and report detection metrics.")
    parser.add_argument("csv_files", nargs="*", type=Path,
                        help="queue CSV files for the threshold curve (default: all priorities)")
    parser.add_argument("--evaluation-dir", type=Path, default=EVALUATION_DIR,
                        help="directory containing the saved priority/method results")
    parser.add_argument("--method", choices=METHODS, default="combined",
                        help="detection method for queue plots (recall covers all methods)")
    parser.add_argument("--plot", choices=["both", "threshold", "comparison"], default="both",
                        help="plots to generate (default: both)")
    parser.add_argument("-o", "--output", type=Path, default=FOLDER / "queue_threshold_curve.png",
                        help="output path for the threshold curve")
    parser.add_argument("--comparison-output", type=Path, default=FOLDER / "queue_comparison.png",
                        help="output path for the six-panel queue comparison")
    args = parser.parse_args()
    EVALUATION_DIR = args.evaluation_dir.resolve()
    print("Evaluation report")
    print(f"Evaluation directory: {EVALUATION_DIR}")
    print(f"Queue detection method: {args.method}")

    if args.plot in ("both", "threshold"):
        csv_files = args.csv_files or [
            EVALUATION_DIR / priority / args.method / "results" / "queue" / "queue_count.csv"
            for priority in PRIORITIES
        ]
        datasets = []
        for path in csv_files:
            if not path.is_file():
                print(f"Skipped (missing queue CSV): {path}", file=sys.stderr)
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
            if args.csv_files:
                parser.error("No queue CSV files are available. Check the input paths.")
            print(f"Skipped threshold curve: no queue CSV files under {EVALUATION_DIR} "
                  f"for method {args.method}.", file=sys.stderr)
        else:
            save_threshold_curve(datasets, args.output)

    if args.plot in ("both", "comparison"):
        try:
            save_queue_comparison(args.method, args.comparison_output)
        except ValueError as error:
            parser.error(str(error))

    try:
        print_prediction_recalls()
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
