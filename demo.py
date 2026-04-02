```python
from scapy.all import ARP, Ether, srp
import socket
import time

# -------------------------------
# ARP SCANNER
# -------------------------------
def arp_scan(target_ip):
    arp_request = ARP(pdst=target_ip)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp_request

    print(f"[+] Scanning network: {target_ip}")
    result = srp(packet, timeout=2, verbose=False)[0]

    devices = []
    for sent, received in result:
        devices.append({
            "ip": received.psrc,
            "mac": received.hwsrc
        })

    return devices


def print_devices(devices):
    print("\nDiscovered Devices:")
    print("IP Address\t\tMAC Address")
    print("-----------------------------------------")
    for device in devices:
        print(f"{device['ip']}\t\t{device['mac']}")


# -------------------------------
# DECORATOR FOR TIMING
# -------------------------------
def timing_decorator(func):
    def wrapper(*args, **kwargs):
        start = time.time()
        result = func(*args, **kwargs)
        end = time.time()
        print(f"\n[+] Scan completed in {end - start:.2f} seconds")
        return result
    return wrapper


# -------------------------------
# PORT SCANNER
# -------------------------------
class PortScanner:
    def __init__(self, target_host, start_port, end_port):
        self.target_host = target_host
        self.start_port = start_port
        self.end_port = end_port

    def is_port_open(self, port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1)
                s.connect((self.target_host, port))
                return True
        except:
            return False

    @timing_decorator
    def scan_ports(self):
        return [
            port for port in range(self.start_port, self.end_port + 1)
            if self.is_port_open(port)
        ]


# -------------------------------
# MAIN
# -------------------------------
def main():
    target_network = input("Enter target network (e.g. 192.168.1.1/24): ")
    devices = arp_scan(target_network)
    print_devices(devices)

    for device in devices:
        print(f"\n[+] Scanning ports for {device['ip']}")
        scanner = PortScanner(device['ip'], 1, 1024)
        open_ports = scanner.scan_ports()
        print(f"Open ports on {device['ip']}: {open_ports}")


if __name__ == "__main__":
    main()
```
