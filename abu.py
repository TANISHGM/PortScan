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

def scan_host(host, familiar_ports):
    """
    Scan a single host on familiar ports with threads.
    """
    results = {"host": host, "open_ports": []}
    with ThreadPoolExecutor(max_workers=len(familiar_ports)) as executor:
        futures = [executor.submit(scan_port, host, port) for port in familiar_ports]
        for future in as_completed(futures):
            port_status = future.result()
            if port_status["status"] == "open":
                results["open_ports"].append(port_status)
    return results

# --- Step 3: Scan All Networks ---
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

# --- Main Execution ---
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
