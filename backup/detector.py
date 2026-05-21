# detector.py
from dataclasses import dataclass, field


@dataclass
class NetworkFlow:
    protocol: str
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    packet_count: int = 0
    byte_count: int = 0
    payload_byte_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    ttl_values: list[int] = field(default_factory=list)

    def update(self, event: "PacketEvent") -> None:
        if self.packet_count == 0:
            self.first_seen = event.timestamp

        self.packet_count += 1
        self.byte_count += event.length
        self.payload_byte_count += event.tcp_payload_len or 0
        self.last_seen = event.timestamp

        if event.ttl is not None:
            self.ttl_values.append(event.ttl)

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def avg_ttl(self) -> float | None:
        if not self.ttl_values:
            return None

        return sum(self.ttl_values) / len(self.ttl_values)

@dataclass
class PacketEvent:
    timestamp: float
    length: int
    src_ip: str | None
    dst_ip: str | None
    protocol: str
    src_port: int | None
    dst_port: int | None
    tcp_flags: str | None
    tcp_seq: int | None
    tcp_ack: int | None
    tcp_window: int | None
    tcp_payload_len: int | None
    ttl: int | None


class SimpleDetector:
    def __init__(self) -> None:
        self.count = 0
        self.flows: dict[tuple[str, str | None, int | None, str | None, int | None], NetworkFlow] = {}

    def _flow_key(self, event: PacketEvent) -> tuple[str, str | None, int | None, str | None, int | None]:
        return (
            event.protocol,
            event.src_ip,
            event.src_port,
            event.dst_ip,
            event.dst_port,
        )

    def process(self, event: PacketEvent) -> None:
        self.count += 1
        key = self._flow_key(event)
        flow = self.flows.get(key)

        if flow is None:
            flow = NetworkFlow(
                protocol=event.protocol,
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                src_port=event.src_port,
                dst_port=event.dst_port,
            )
            self.flows[key] = flow

        flow.update(event)

        print(
            f"[{self.count}] flow={flow.protocol} "
            f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} "
            f"packets={flow.packet_count} bytes={flow.byte_count} "
            f"payload_bytes={flow.payload_byte_count} duration={flow.duration:.3f}s"
        )
