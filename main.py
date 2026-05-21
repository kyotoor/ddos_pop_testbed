from scapy.all import *
import time
import packets
import socket

def main() -> None:
    start_time = time.time()
    flows = {}
    hostname = socket.gethostname()
    my_ip = socket.gethostbyname(hostname)

    def packet_handler(packet):
        packets.process_packets(my_ip, flows, packet)

    sniffer = AsyncSniffer(
        iface="enp0s31f6",
        filter = "tcp or udp",
        prn = packet_handler,
        store = False
        )

    while True:
        sniffer.start()
        time.sleep(5)
        sniffer.stop()
        for flow_key in flows:
            del flows[flow_key]["start_time"]
        print(flows)
        flows.clear()

        if time.time() - start_time > 10:
            break

if __name__ == "__main__":
    main()



