import psutil
import socket
import ipaddress
import json
from concurrent.futures import ThreadPoolExecutor, as_completed

# --- Step 1: Identify Local Networks ---
def get_local_networks():
    networks = []
    for interface, addresses in psutil.net_if_addrs().items():
        for addr_info in addresses:
            if addr_info.family == socket.AF_INET:
                ip_address = addr_info.address
                netmask = addr_info.netmask
                if not ip_address.startswith("127.") and ip_address != "0.0.0.0":
                    try:
                        network_address = ipaddress.ip_network(f"{ip_address}/{netmask}", strict=False)
                        networks.append(str(network_address))
                    except ValueError:
                        continue
    return networks

# --- Step 2: Fast Port Scan using sockets ---
def scan_port(host, port, timeout=2):
    """
    Try to connect to a given host/port with a timeout.
    Returns open if success, closed otherwise.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            if result == 0:
                return {"port": port, "status": "open"}
    except Exception:
        pass
    return {"port": port, "status": "closed"}

# --- New Step: Vulnerability Analysis ---
def analyze_vulnerabilities(port):
    """
    Returns potential vulnerabilities and risk level for a given port.
    """
    # A dictionary mapping ports to vulnerability information
    port_vulnerabilities = {
        21: {
            "service": "FTP (File Transfer Protocol)",
            "risk": "High",
            "vulnerabilities": "FTP is inherently insecure and transmits credentials and data in plaintext, making it vulnerable to packet sniffing. Misconfigured FTP servers can allow unauthorized file access, upload malicious files, or enable directory traversal.",
            "attack_possibilities": "Man-in-the-middle attacks, credential theft, unauthorized file access, malicious file upload.",
        },
        22: {
            "service": "SSH (Secure Shell)",
            "risk": "Medium",
            "vulnerabilities": "SSH is secure by design, but poor security practices like using weak passwords or default credentials, leaving it exposed to brute-force attacks.",
            "attack_possibilities": "Brute-force attacks, gaining shell access to the host, credential compromise.",
        },
        23: {
            "service": "Telnet",
            "risk": "High",
            "vulnerabilities": "Telnet transmits data, including login credentials, in plaintext. This makes it highly vulnerable to eavesdropping and man-in-the-middle attacks.",
            "attack_possibilities": "Credential theft, unauthorized remote access, command execution on the host.",
        },
        53: {
             "service": "DNS (Domain Name System)",
             "risk": "Medium",
             "vulnerabilities": "An open DNS port can be a target for DNS cache poisoning, DNS amplification attacks, or zone transfers if not properly configured. This can lead to network disruption or manipulation of DNS records.",
             "attack_possibilities": "DNS spoofing, cache poisoning, DNS amplification attacks, DoS (Denial of Service).",
       },
        25: {
            "service": "SMTP (Simple Mail Transfer Protocol)",
            "risk": "Medium",
            "vulnerabilities": "An open SMTP port can be exploited for spam relaying, email spoofing, and denial-of-service attacks. Misconfigured servers may leak sensitive information.",
            "attack_possibilities": "Email spoofing, spam relaying, server information leakage.",
        },
        80: {
            "service": "HTTP (Web Server)",
            "risk": "Low to High",
            "vulnerabilities": "An open port 80 could signify a web server. Depending on the server's security, it could be vulnerable to various attacks like SQL injection, cross-site scripting (XSS), directory traversal, or known exploits in the web application software.",
            "attack_possibilities": "SQL injection, XSS, server-side request forgery (SSRF), Denial of Service (DoS).",
        },
        110: {
            "service": "POP3 (Post Office Protocol 3)",
            "risk": "High",
            "vulnerabilities": "Like Telnet and FTP, POP3 is insecure and transmits passwords and emails in plaintext, making it vulnerable to sniffing.",
            "attack_possibilities": "Credential theft, eavesdropping on email communications.",
        },
        143: {
            "service": "IMAP (Internet Message Access Protocol)",
            "risk": "Medium",
            "vulnerabilities": "IMAP without SSL/TLS sends credentials in plaintext, making it vulnerable to man-in-the-middle attacks and credential theft.",
            "attack_possibilities": "Credential theft, eavesdropping on email communications.",
        },
        443: {
            "service": "HTTPS (Secure Web Server)",
            "risk": "Low to Medium",
            "vulnerabilities": "HTTPS is a secure version of HTTP. However, vulnerabilities can still exist in the underlying web application, such as unpatched software, weak encryption protocols, or misconfigurations that allow for attacks like SQL injection or cross-site scripting (XSS).",
            "attack_possibilities": "Vulnerabilities in the web application (SQL injection, XSS), server misconfigurations.",
        },
        3306: {
            "service": "MySQL Database",
            "risk": "High",
            "vulnerabilities": "An exposed MySQL database is highly dangerous. It can be susceptible to unauthorized access with weak credentials, leading to data theft, data destruction, and full control over the database.",
            "attack_possibilities": "Credential theft, unauthorized data access, data exfiltration, database corruption.",
        },
        3389: {
            "service": "RDP (Remote Desktop Protocol)",
            "risk": "High",
            "vulnerabilities": "Exposing RDP to the network without strong security measures (like a VPN) can allow for brute-force attacks against user accounts. A successful attack can grant the attacker full remote control of the machine.",
            "attack_possibilities": "Brute-force attacks, unauthorized remote access, complete system compromise.",
        },
        8080: {
            "service": "HTTP Proxy/Web Server",
            "risk": "Low to High",
            "vulnerabilities": "Often used for web proxies or alternative web servers. The same vulnerabilities as port 80 apply here, including potential for misconfigured applications, outdated software, and exposure to web attacks like SQL injection and XSS.",
            "attack_possibilities": "Similar to port 80, including application-level vulnerabilities and misconfigurations.",
        }
    }
    return port_vulnerabilities.get(port, {
        "service": "Unknown",
        "risk": "Unknown",
        "vulnerabilities": "This is a non-standard port. Its security depends on the service running on it. An open port is always a potential entry point for attackers.",
        "attack_possibilities": "Depends on the running service.",
    })

def scan_host(host, familiar_ports):
    """
    Scan a single host on familiar ports with threads and analyze vulnerabilities.
    """
    results = {"host": host, "open_ports": []}
    with ThreadPoolExecutor(max_workers=len(familiar_ports)) as executor:
        futures = [executor.submit(scan_port, host, port) for port in familiar_ports]
        for future in as_completed(futures):
            port_status = future.result()
            if port_status and port_status["status"] == "open":
                vulnerability_info = analyze_vulnerabilities(port_status["port"])
                port_status.update(vulnerability_info)
                results["open_ports"].append(port_status)
    return results

# --- Main Execution (The rest of the code remains the same) ---
def run_scan(network, familiar_ports):
    """
    Scan all hosts in a network (first 50 IPs for speed).
    """
    print(f"\n[THREAD] Scanning network: {network}...")
    results = []
    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts_to_scan = list(net.hosts())[:50]  # limit to first 50 for speed
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(scan_host, str(host), familiar_ports) for host in hosts_to_scan]
            for future in as_completed(futures):
                host_result = future.result()
                if host_result["open_ports"]:
                    results.append(host_result)
    except Exception as e:
        print(f"Error scanning {network}: {e}")
    return results

if __name__ == "__main__":
    print("Ultra-Fast AI-Agent Vulnerability Scanner (Socket Version)")
    print("--------------------------------------------------------")

    familiar_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080]

    local_networks = get_local_networks()
    if not local_networks:
        print("No active local network interfaces found.")
    else:
        print(f"Found networks: {', '.join(local_networks)}")
        print(f"Scanning ports: {familiar_ports}")

        all_results = []
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(run_scan, net, familiar_ports) for net in local_networks]
            for future in as_completed(futures):
                all_results.extend(future.result())

        if not all_results:
            print("\nNo devices with familiar open ports found.")
        else:
            print("\nScan complete. Results:")
            print(json.dumps(all_results, indent=2))

    print("\nScan process finished.")