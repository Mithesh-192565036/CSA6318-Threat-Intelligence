TRUSTED_HEALTH_DOMAINS = {"hospital.org", "lab.hospital.org"}
DEVICE_BINDINGS = {
    "10.10.20.15": "AA:BB:CC:11:22:33",  
    "10.10.20.40": "AA:BB:CC:44:55:66", 
}


def verify_email_sender(sender_email: str, spf_pass: bool, dkim_pass: bool) -> str:
    domain = sender_email.split("@")[-1].strip().lower()
    if domain in TRUSTED_HEALTH_DOMAINS and spf_pass and dkim_pass:
        return f"[ALLOW] Verified clinical sender: {sender_email}"
    return f"[BLOCK] Possible email spoofing from: {sender_email}"


def verify_device_binding(ip_addr: str, mac_addr: str) -> str:
    expected_mac = DEVICE_BINDINGS.get(ip_addr)
    if expected_mac and expected_mac.lower() == mac_addr.strip().lower():
        return f"[ALLOW] IP/MAC match for {ip_addr}"
    return f"[BLOCK] Possible ARP/IP spoofing: {ip_addr} claiming {mac_addr}"


if __name__ == "__main__":
    print(verify_email_sender("records@lab.hospital.org", True, True))
    print(verify_email_sender("billing@hospital-support.org", False, False))
    print(verify_device_binding("10.10.20.15", "AA:BB:CC:11:22:33"))
    print(verify_device_binding("10.10.20.15", "DE:AD:BE:EF:00:01"))
