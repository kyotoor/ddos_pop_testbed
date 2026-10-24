import argparse
import csv
from datetime import datetime
from pathlib import Path
import sys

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
QUEUE_Y_MAX = 5000  # Y軸の上限
QUEUE_THRESHOLDS = (4500, 4500, 4500)  # 赤い閾値線・超過回数の集計対象。() で両方無効

QUEUE_PANELS = [
    ("small", "Small Window Size"),
    ("medium", "Medium Window Size"),
    ("large", "Large Window Size"),
    ("lstm", "LSTM"),
    ("xgb_simple", "XGBRanker"),
    ("xgb", "XGBRanker + STL Component (Proposal)"),
]

def load_queue_data(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "timestamp" not in reader.fieldnames:
            raise ValueError(f"{path}: timestamp列が必要です。")
        if len(reader.fieldnames) < 2:
            raise ValueError(f"{path}: キュー値の列が必要です。")
        columns = [column for column in reader.fieldnames if column != "timestamp"]
        rows = list(reader)
        try:
            values = np.array([[float(row[column]) for column in columns] for row in rows])
        except (TypeError, ValueError) as error:
            raise ValueError(f"{path}: キュー値には数値が必要です。") from error
    if values.size == 0 or not np.all(np.isfinite(values) & (values >= 0)):
        raise ValueError(f"{path}: キュー値には有限の非負数が必要です。")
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


def print_queue_excursions(label, values):
    summaries = []
    for threshold in QUEUE_THRESHOLDS:
        counts = count_queue_excursions(values, threshold)
        # 合計はIP別回数の和。同時に複数IPが超過した場合はIPごとに数える。
        summaries.append(f"閾値{threshold:g}={int(counts.sum())}回")
    if summaries:
        print(f"{label}: 超過回数 " + ", ".join(summaries))


def load_prediction_counts(directory):
    """predictionの全IPの「総フロー数 検出フロー数」を合算する。"""
    paths = sorted(directory.glob("ip_*.txt"))
    if not paths:
        raise FileNotFoundError(f"{directory}: predictionファイルがありません。")
    total = detected = 0
    for path in paths:
        try:
            flow_count, detected_count = map(int, path.read_text(encoding="utf-8-sig").split())
        except ValueError as error:
            raise ValueError(f"{path}: 総フロー数と検出フロー数の2整数が必要です。") from error
        if not 0 <= detected_count <= flow_count:
            raise ValueError(f"{path}: 0 <= 検出フロー数 <= 総フロー数である必要があります。")
        total += flow_count
        detected += detected_count
    return total, detected


def print_prediction_recalls():
    # 現在の実験は攻撃フローのみ。pred=1が攻撃判定なので、
    # 全IPの検出数がTP、総フロー数から検出数を引いた値がFNとなる。
    for priority in PREDICTION_PRIORITIES:
        for method in METHODS:
            label = f"{priority}/{method}"
            directory = EVALUATION_DIR / priority / method / "results" / "prediction"
            try:
                total, detected = load_prediction_counts(directory)
            except FileNotFoundError:
                print(f"{label}: Recall=N/A（predictionファイルなし）")
                continue
            if total == 0:
                print(f"{label}: Recall=N/A（総フロー数=0）")
            else:
                recall = detected / total
                print(f"{label}: Recall={recall:.6f} ({recall:.2%}), "
                      f"TP={detected}, FN={total - detected}")


def load_processing_totals(directory):
    """全IPの「検出処理CPU秒数 パケット数」を合算する。"""
    paths = sorted(directory.glob("timing_ip_*.txt"))
    if not paths:
        raise FileNotFoundError("計測ファイルなし")
    timing_names = {path.name for path in paths}
    if any(f"timing_{path.name}" not in timing_names for path in directory.glob("ip_*.txt")):
        raise FileNotFoundError("一部IPの計測ファイルなし")

    cpu_seconds = 0.0
    packet_count = 0
    for path in paths:
        try:
            seconds_text, packets_text = path.read_text(encoding="utf-8-sig").split()
            seconds = float(seconds_text)
            packets = int(packets_text)
        except ValueError as error:
            raise ValueError(f"{path}: CPU秒数とパケット数の2値が必要です。") from error
        if not np.isfinite(seconds) or seconds < 0 or packets < 0:
            raise ValueError(f"{path}: CPU秒数は有限の非負数、パケット数は非負整数が必要です。")
        cpu_seconds += seconds
        packet_count += packets
    return cpu_seconds, packet_count


def print_processing_times():
    for priority in PREDICTION_PRIORITIES:
        for method in METHODS:
            label = f"{priority}/{method}"
            directory = EVALUATION_DIR / priority / method / "results" / "prediction"
            try:
                cpu_seconds, packet_count = load_processing_totals(directory)
            except FileNotFoundError as error:
                print(f"{label}: ProcessingCPU=N/A（{error}）")
                continue
            if packet_count == 0:
                print(f"{label}: ProcessingCPU=N/A（処理パケット数=0）")
            else:
                microseconds_per_packet = cpu_seconds / packet_count * 1_000_000
                print(f"{label}: ProcessingCPU={microseconds_per_packet:.6f} µs/packet, "
                      f"CPU={cpu_seconds:.6f}s, packets={packet_count}")


def save_queue_comparison(method, output):
    if not np.isfinite(QUEUE_Y_MAX) or QUEUE_Y_MAX <= 0:
        raise ValueError("QUEUE_Y_MAX には有限の正数を設定してください。")
    if not all(np.isfinite(value) and value >= 0 for value in QUEUE_THRESHOLDS):
        raise ValueError("QUEUE_THRESHOLDS には有限の非負数を設定してください。")
    datasets = {}
    for priority, _ in QUEUE_PANELS:
        path = EVALUATION_DIR / priority / method / "results" / "queue" / "queue_count.csv"
        if not path.is_file():
            print(f"スキップ（CSVなし）: {path}", file=sys.stderr)
            continue
        timestamps, columns, values = load_queue_data(path)
        try:
            times = np.array([datetime.fromisoformat(timestamp) for timestamp in timestamps])
        except ValueError as error:
            raise ValueError(f"{path}: timestamp列には日時が必要です。") from error
        order = np.argsort(times, kind="stable")
        datasets[priority] = (times[order], columns, values[order])
        print_queue_excursions(f"{priority}/{method}", values[order])
    if not datasets:
        raise ValueError("比較図を描画できるキューCSVがありません。")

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
    print(f"出力: {output.resolve()}")


def save_threshold_curve(datasets, output):
    max_value = 5000

    thresholds = np.arange(max_value, -1, -1)  # 閾値をmax_valueから0へ1ずつ下げる
    fig, ax = plt.subplots(figsize=(6, 6), layout="constrained")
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
           ylabel="Queue observations at or above threshold")
    ax.set_xticks(range(0, max_value + 1, 1000))
    ax.set_yticks(range(0, 101, 10))
    ax.yaxis.set_major_formatter(PercentFormatter(xmax=100, decimals=0))
    ax.grid(alpha=0.3)
    ax.legend(loc="upper left")
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output, dpi=220)
    plt.close(fig)
    print(f"出力: {output.resolve()}")


def main():
    parser = argparse.ArgumentParser(description="キューの閾値曲線と6手法の比較図を作成します。")
    parser.add_argument("csv_files", nargs="*", type=Path, help="閾値曲線用のCSV（省略時は全手法）")
    parser.add_argument("--method", choices=METHODS, default="combined",
                        help="キュー図の検出method（Recall・ProcessingCPUは全methodを表示）")
    parser.add_argument("--plot", choices=["both", "threshold", "comparison"], default="both")
    parser.add_argument("-o", "--output", type=Path, default=FOLDER / "queue_threshold_curve.png",
                        help="閾値曲線の出力先")
    parser.add_argument("--comparison-output", type=Path, default=FOLDER / "queue_comparison.png",
                        help="6手法の比較図の出力先")
    args = parser.parse_args()

    if args.plot in ("both", "threshold"):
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
        save_threshold_curve(datasets, args.output)

    if args.plot in ("both", "comparison"):
        try:
            save_queue_comparison(args.method, args.comparison_output)
        except ValueError as error:
            parser.error(str(error))

    try:
        print_prediction_recalls()
        print_processing_times()
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
