import socket


def scan_ports(host: str, ports: list[int], timeout: float = 1.0) -> list[tuple[int, str]]:
    open_ports: list[tuple[int, str]] = []

    common_services = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        8080: "HTTP-Alt",
    }

    for port in ports:
        
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            if result == 0:
                service = common_services.get(port, "Unknown")
                open_ports.append((port, service))

    return open_ports


if __name__ == "__main__":
    target = "scanme.nmap.org"  
    ports_to_check = [21, 22, 80, 443, 3389, 8080]

    print(f"Scanning {target}...")
    try:
        resolved_ip = socket.gethostbyname(target)
        print(f"Resolved IP: {resolved_ip}\n")

        found = scan_ports(resolved_ip, ports_to_check)
        if found:
            for port, service in found:
                print(f"  [OPEN] Port {port} ({service})")
        else:
            print("  No open ports found in the checked list.")
    except socket.gaierror:
        print("Could not resolve target hostname.")
