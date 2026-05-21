# main.py
from detector import SimpleDetector
from capture import start_capture


def main() -> None:
    iface = "enp0s31f6"
    detector = SimpleDetector()

    start_capture(
        iface = iface,
        handler = detector.process,
        bpf_filter = "ip",
        max_packets = 10,
    )

if __name__ == "__main__":
    main()
