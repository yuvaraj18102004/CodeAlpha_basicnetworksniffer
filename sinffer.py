from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

# Function to process each packet
def analyze_packet(packet):
    print("=" * 80)
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Packet Captured:")

    # Check if packet has an IP layer
    if IP in packet:
        ip_layer = packet[IP]
        print(f"Source IP: {ip_layer.src}")
        print(f"Destination IP: {ip_layer.dst}")
        print(f"Protocol: {ip_layer.proto}")

        # Check for TCP
        if TCP in packet:
            tcp_layer = packet[TCP]
            print(f"Protocol: TCP | Src Port: {tcp_layer.sport} -> Dst Port: {tcp_layer.dport}")

        # Check for UDP
        elif UDP in packet:
            udp_layer = packet[UDP]
            print(f"Protocol: UDP | Src Port: {udp_layer.sport} -> Dst Port: {udp_layer.dport}")

        # Check for ICMP
        elif ICMP in packet:
            print("Protocol: ICMP")

        # Check for raw data/payload
        if Raw in packet:
            payload = packet[Raw].load
            try:
                print("Payload:")
                print(payload.decode(errors='ignore'))  # Try decoding as string
            except:
                print("Payload (raw bytes):", payload)

    else:
        print("Non-IP Packet")

# Start sniffing
def start_sniffing(interface=None):
    print("[*] Starting packet sniffing... (Press Ctrl+C to stop)\n")
    sniff(prn=analyze_packet, store=False, iface=interface)

if __name__ == "__main__":
    # Optional: specify interface like 'eth0' or 'Wi-Fi'
    start_sniffing()
