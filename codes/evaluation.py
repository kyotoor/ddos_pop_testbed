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

# 比較図の設定（config.pyで調整する）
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


# 集計結果を表で表示
def print_table(title, headers, rows, *, numeric_columns = (), note = None):
    table = [headers]
    for row in rows:
        table.append([str(value) for value in row])

    widths = []
    for column in zip(*table):
        widths.append(max(len(value) for value in column))

    print(f"\n{title}")
    if note:
        print(note)
    for row_index, row in enumerate(table):
        cells = []
        for column_index, (value, width) in enumerate(zip(row, widths)):
            if column_index in numeric_columns:
                cells.append(value.rjust(width))
            else:
                cells.append(value.ljust(width))
        print("  ".join(cells).rstrip())
        if row_index == 0:
            print("  ".join("-" * width for width in widths))


# キューCSVの読み込み（行: 時刻、列: IP）
def load_queue_data(path):
    with path.open(encoding = "utf-8-sig", newline = "") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "timestamp" not in reader.fieldnames:
            raise ValueError(f"{path}: a timestamp column is required.")
        if len(reader.fieldnames) < 2:
            raise ValueError(f"{path}: at least one queue-value column is required.")
        columns = [column for column in reader.fieldnames if column != "timestamp"]
        rows = list(reader)
        values = []
        try:
            for row in rows:
                values.append([float(row[column]) for column in columns])
        except (TypeError, ValueError) as error:
            raise ValueError(f"{path}: queue values must be numeric.") from error
    values = np.array(values)
    if values.size == 0 or not np.all(np.isfinite(values) & (values >= 0)):
        raise ValueError(f"{path}: queue values must be finite, non-negative numbers.")
    return [row["timestamp"] for row in rows], columns, values


def load_queue_values(path):
    return load_queue_data(path)[2].ravel()


def load_threshold_datasets(csv_files, evaluation_dir, method):
    explicit_files = bool(csv_files)
    if not csv_files:
        csv_files = []
        for priority in PRIORITIES:
            path = evaluation_dir / priority / method / "results" / "queue" / "queue_count.csv"
            csv_files.append(path)

    datasets = []
    for path in csv_files:
        if not path.is_file():
            print(f"Skipped (missing queue CSV): {path}", file = sys.stderr)
            continue
        values = load_queue_values(path)
        try:
            relative_path = path.resolve().relative_to(evaluation_dir.resolve())
            label = "/".join(relative_path.parts[:2])
        except ValueError:
            label = str(path)
        datasets.append((label, values))

    if not datasets:
        if explicit_files:
            raise ValueError("No queue CSV files are available. Check the input paths.")
        print(f"Skipped threshold curve: no queue CSV files under {evaluation_dir} "
              f"for method {method}.", file = sys.stderr)
    return datasets


# 閾値超過回数（閾値以下に戻った時点で1回と数える）
def count_queue_excursions(values, threshold):
    """IPごとに、連続した閾値超過区間が閾値以下に戻った回数を数える。

    閾値と同じ値は超過に含めない。先頭から超過している区間も戻れば1回、
    末尾で超過中の区間は未完了なので数えない。
    """
    above = values > threshold
    returned = above[:-1] & ~above[1:]
    return np.count_nonzero(returned, axis = 0)


def print_queue_excursions(datasets):
    thresholds = []
    for threshold in QUEUE_THRESHOLDS:
        if threshold not in thresholds:
            thresholds.append(threshold)
    if not thresholds:
        return
    rows = []
    for label, values in datasets:
        # 合計はIP別回数の和。同時に複数IPが超過した場合はIPごとに数える。
        row = [label]
        for threshold in thresholds:
            counts = count_queue_excursions(values, threshold)
            row.append(f"{int(counts.sum()):,}")
        rows.append(row)

    headers = ["Dataset"] + [f"> {threshold:,g}" for threshold in thresholds]
    print_table(
        "Completed queue excursions", headers, rows,
        numeric_columns = range(1, len(thresholds) + 1),
        note = "Counts are summed across IPs when the queue returns to <= threshold.",
    )


# 検出結果の読み込みとRecallの集計
def load_prediction_counts(directory):
    """predictionの「総フロー数 検出フロー数」を全IP合計とIP別で返す。"""
    paths = sorted(directory.glob("ip_*.txt"))
    if not paths:
        raise FileNotFoundError(f"{directory}: no prediction files found.")
    total = 0
    detected = 0
    ip_counts = {}
    for path in paths:
        try:
            counts = path.read_text(encoding = "utf-8-sig").split()
            flow_count, detected_count = map(int, counts)
        except ValueError as error:
            raise ValueError(f"{path}: expected two integers: total flows and detected flows.") from error
        if not 0 <= detected_count <= flow_count:
            raise ValueError(f"{path}: expected 0 <= detected flows <= total flows.")
        total += flow_count
        detected += detected_count
        ip_counts[path.stem.removeprefix("ip_")] = (flow_count, detected_count)
    return total, detected, ip_counts


def print_prediction_recalls(evaluation_dir = None):
    # 現在の実験は攻撃フローのみ。pred=1が攻撃判定なので、
    # 全IPの検出数がTP、総フロー数から検出数を引いた値がFNとなる。
    if evaluation_dir is None:
        evaluation_dir = EVALUATION_DIR

    rows = []
    ip_rows = []
    for priority in PREDICTION_PRIORITIES:
        joint_directory = evaluation_dir / priority / "combined" / "results" / "prediction"
        joint_run = any((joint_directory / method).is_dir() for method in METHODS)
        for method in METHODS:
            if joint_run:
                # Read all methods from the same run, even if one result is missing.
                directory = joint_directory / method
            else:
                directory = evaluation_dir / priority / method / "results" / "prediction"
            try:
                total, detected, ip_counts = load_prediction_counts(directory)
            except FileNotFoundError:
                rows.append((priority, method, "N/A", "N/A", "N/A", "N/A", "No prediction files"))
                continue
            if total == 0:
                rows.append((priority, method, "N/A", "N/A", "0", "0", "Total flows = 0"))
            else:
                recall = detected / total
                missed = total - detected
                rows.append((priority, method, f"{recall:.6f}", f"{recall:.2%}",
                             f"{detected:,}", f"{missed:,}", "OK"))
            for ip, (flow_count, detected_count) in ip_counts.items():
                if flow_count == 0:
                    ip_rows.append((priority, method, ip, "N/A", "N/A", "0", "0", "Total flows = 0"))
                else:
                    recall = detected_count / flow_count
                    missed = flow_count - detected_count
                    ip_rows.append((priority, method, ip, f"{recall:.6f}", f"{recall:.2%}",
                                    f"{detected_count:,}", f"{missed:,}", "OK"))
    print_table(
        "Detection recall (all methods)",
        ("Priority", "Method", "Recall", "Recall (%)", "TP", "FN", "Status"), rows,
        numeric_columns = (2, 3, 4, 5),
        note = "Recall = TP / (TP + FN); attack-only flow counts are summed across IPs.",
    )
    print_table(
        "Detection recall by IP (all methods)",
        ("Priority", "Method", "IP", "Recall", "Recall (%)", "TP", "FN", "Status"), ip_rows,
        numeric_columns = (3, 4, 5, 6),
        note = "Recall = TP / (TP + FN); each row uses attack-only flow counts for one IP.",
    )


# キュー長の時系列を6パネルで比較
def save_queue_comparison(method, output, evaluation_dir = None):
    if evaluation_dir is None:
        evaluation_dir = EVALUATION_DIR
    if not np.isfinite(QUEUE_Y_MAX) or QUEUE_Y_MAX <= 0:
        raise ValueError("QUEUE_Y_MAX must be a finite, positive number.")
    for threshold in QUEUE_THRESHOLDS:
        if not np.isfinite(threshold) or threshold < 0:
            raise ValueError("QUEUE_THRESHOLDS must contain finite, non-negative numbers.")

    datasets = {}
    excursion_datasets = []
    all_columns = set()
    for priority, _ in QUEUE_PANELS:
        path = evaluation_dir / priority / method / "results" / "queue" / "queue_count.csv"
        if not path.is_file():
            print(f"Skipped (missing queue CSV): {path}", file = sys.stderr)
            continue
        timestamps, columns, values = load_queue_data(path)
        try:
            times = np.array([datetime.fromisoformat(timestamp) for timestamp in timestamps])
        except ValueError as error:
            raise ValueError(f"{path}: timestamps must be valid ISO date/time values.") from error
        order = np.argsort(times, kind = "stable")
        times = times[order]
        values = values[order]
        datasets[priority] = (times, columns, values)
        excursion_datasets.append((f"{priority}/{method}", values))
        all_columns.update(columns)
    if not datasets:
        print(f"Skipped queue comparison: no queue CSV files under {evaluation_dir} "
              f"for method {method}.", file = sys.stderr)
        return
    print_queue_excursions(excursion_datasets)

    # IPごとの色を全パネルで統一し、凡例を図の下に一度だけ表示する。
    all_columns = sorted(all_columns)
    color_map = plt.get_cmap("tab10")
    colors = {}
    for index, column in enumerate(all_columns):
        colors[column] = color_map(index % 10)
    with plt.rc_context({"font.family": "serif"}):
        fig, axes = plt.subplots(3, 2, figsize = (10, 9), sharey = True)
        handles = {}
        for ax, (priority, title) in zip(axes.flat, QUEUE_PANELS):
            if priority in datasets:
                times, columns, values = datasets[priority]
                for index, column in enumerate(columns):
                    label = f"192.168.100.{column}" if column.isdecimal() else column
                    line, = ax.plot(
                        times, values[:, index], color = colors[column],
                        linewidth = 0.7, label = label,
                    )
                    handles[column] = line
            else:
                ax.text(0.5, 0.5, "No data", ha = "center", va = "center", transform = ax.transAxes)
            for threshold in QUEUE_THRESHOLDS:
                ax.axhline(threshold, color = "red", linestyle = "--", linewidth = 1)
            ax.set(ylim = (0, QUEUE_Y_MAX), xlabel = title)
            ax.yaxis.set_major_locator(MaxNLocator(nbins = 5, min_n_ticks = 2))
            ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks = 4, maxticks = 8))
            ax.tick_params(axis = "x", bottom = False, labelbottom = False)
            ax.tick_params(axis = "y", labelsize = 8)
            ax.grid(alpha = 0.3)
        fig.supylabel("Queued Flows", x = 0.015, fontsize = 12)
        fig.legend([handles[column] for column in all_columns],
                   [handles[column].get_label() for column in all_columns],
                   title = "IP", ncol = 2, loc = "lower center", fontsize = 8, title_fontsize = 9,
                   bbox_to_anchor = (0.5, 0.005))
        fig.subplots_adjust(left = 0.08, right = 0.99, top = 0.99, bottom = 0.19,
                            hspace = 0.18, wspace = 0.03)
        output.parent.mkdir(parents = True, exist_ok = True)
        fig.savefig(output, dpi = 220)
        plt.close(fig)
    print(f"\nSaved queue comparison: {output.resolve()}")


# 閾値以上のキュー長の割合とAUC
def save_threshold_curve(datasets, output):
    shared_max = max(float(np.max(values)) for _, values in datasets)
    plot_max = max(1, int(np.ceil(shared_max)))  # 全キュー長を表示。すべて0でも軸幅を確保する。

    thresholds = np.arange(plot_max, -1, -1)  # 表示範囲内で閾値を1ずつ下げる
    fig, ax = plt.subplots(figsize = (6, 6), layout = "constrained")
    rows = []
    for label, values in datasets:
        # CSVごとに「閾値以上の個数 ÷ 全観測数 × 100」を計算する。
        sorted_values = np.sort(values)
        counts_below = np.searchsorted(sorted_values, thresholds, side = "left")
        counts_at_or_above = values.size - counts_below
        percentages = counts_at_or_above / values.size * 100
        # 非負のキュー長では、閾値0〜全域の超過率の積分は平均キュー長×100。
        # 全データ共通の最大値で正規化する。
        auc = float(np.mean(values)) * 100
        normalized_auc = 0.0
        if shared_max > 0:
            normalized_auc = auc / (shared_max * 100)
        rows.append((label, f"{auc:,.6f}", f"{normalized_auc:.6f}"))
        ax.step(thresholds, percentages, where = "post", label = label, linewidth = 2)

    print_table(
        "Queue threshold AUC", ("Dataset", "AUC", "Normalized AUC"), rows,
        numeric_columns = (1, 2),
        note = (f"Full AUC: thresholds 0 to {shared_max:,.6g}, percentages 0 to 100; "
                "independent of plot limits. Normalized by the shared maximum queue value x 100."),
    )
    ax.set(xlim = (plot_max, 0), ylim = (0, 50), xlabel = "Threshold",
           ylabel = "Queue observations at or above threshold")
    ax.xaxis.set_major_locator(MaxNLocator(nbins = 6, integer = True))
    ax.set_yticks(range(0, 51, 10))
    ax.yaxis.set_major_formatter(PercentFormatter(xmax = 100, decimals = 0))
    ax.grid(alpha = 0.3)
    ax.legend(loc = "upper left")
    output.parent.mkdir(parents = True, exist_ok = True)
    fig.savefig(output, dpi = 220)
    plt.close(fig)
    print(f"\nSaved threshold curve: {output.resolve()}")


def main():
    parser = argparse.ArgumentParser(description = "Create queue plots and report detection metrics.")
    parser.add_argument("csv_files", nargs = "*", type = Path,
                        help = "queue CSV files for the threshold curve (default: all priorities)")
    parser.add_argument("--evaluation-dir", type = Path, default = EVALUATION_DIR,
                        help = "directory containing the saved priority/method results")
    parser.add_argument("--method", choices = METHODS, default = "combined",
                        help = "detection method for queue plots (recall covers all methods)")
    parser.add_argument("--plot", choices = ["both", "threshold", "comparison"], default = "both",
                        help = "plots to generate (default: both)")
    parser.add_argument("-o", "--output", type = Path, default = FOLDER / "queue_threshold_curve.png",
                        help = "output path for the threshold curve")
    parser.add_argument("--comparison-output", type = Path, default = FOLDER / "queue_comparison.png",
                        help = "output path for the six-panel queue comparison")
    args = parser.parse_args()
    evaluation_dir = args.evaluation_dir.resolve()
    print("Evaluation report")
    print(f"Evaluation directory: {evaluation_dir}")
    print(f"Queue detection method: {args.method}")

    if args.plot in ("both", "threshold"):
        try:
            datasets = load_threshold_datasets(args.csv_files, evaluation_dir, args.method)
        except ValueError as error:
            parser.error(str(error))
        if datasets:
            save_threshold_curve(datasets, args.output)

    try:
        if args.plot in ("both", "comparison"):
            save_queue_comparison(args.method, args.comparison_output, evaluation_dir)

        print_prediction_recalls(evaluation_dir)
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
