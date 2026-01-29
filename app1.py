import psutil
import socket
import ipaddress
import json
import time
import networkx as nx
import matplotlib.pyplot as plt
from concurrent.futures import ThreadPoolExecutor, as_completed
import nmap

# --- Step 1: Identify Local Networks ---
def get_local_networks():
    """Identifies and returns all active local network addresses."""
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

# --- Step 2: Advanced Port Scan using Nmap ---
def advanced_scan_host(host, familiar_ports):
    """
    Scans a single host using Nmap for detailed service and version information.
    """
    nm = nmap.PortScanner()
    
    ports_to_scan = ','.join(map(str, familiar_ports))
    
    try:
        nm.scan(host, ports=ports_to_scan, arguments='-sV -T4')
    except nmap.nmap.PortScannerError as e:
        print(f"Nmap scan error on host {host}: {e}")
        return {"host": host, "open_ports": []}

    results = {"host": host, "open_ports": []}
    
    if host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            lport = list(nm[host][proto].keys())
            lport.sort()
            for port in lport:
                if nm[host][proto][port]['state'] == 'open':
                    service_info = nm[host][proto][port]
                    
                    analysis = analyze_vulnerabilities(port, service_info)
                    
                    results["open_ports"].append(analysis)
    return results

# --- Step 3: Vulnerability Analysis (Updated) ---
def analyze_vulnerabilities(port, service_info):
    """
    Returns potential vulnerabilities and risk level for a given port, enhanced with Nmap data.
    """
    # Base mapping for common ports
    port_vulnerabilities = {
        21: {"service": "FTP", "risk": "High", "vulnerabilities": "FTP transmits credentials in plaintext. Misconfiguration can allow unauthorized file access or directory traversal.", "attack_possibilities": "Man-in-the-middle attacks, credential theft, unauthorized file access."},
        22: {"service": "SSH", "risk": "Medium", "vulnerabilities": "SSH is secure but vulnerable to brute-force attacks with weak passwords.", "attack_possibilities": "Brute-force attacks, shell access, credential compromise."},
        23: {"service": "Telnet", "risk": "High", "vulnerabilities": "Telnet transmits data in plaintext, making it highly vulnerable to eavesdropping.", "attack_possibilities": "Credential theft, unauthorized remote access."},
        25: {"service": "SMTP", "risk": "Medium", "vulnerabilities": "Can be exploited for spam relaying, email spoofing, and denial-of-service attacks.", "attack_possibilities": "Email spoofing, spam relaying."},
        53: {"service": "DNS", "risk": "Medium", "vulnerabilities": "An open DNS port can be a target for DNS cache poisoning, or DNS amplification attacks.", "attack_possibilities": "DNS spoofing, cache poisoning, DoS."},
        80: {"service": "HTTP", "risk": "Low to High", "vulnerabilities": "Web servers can have vulnerabilities like SQL injection, XSS, or directory traversal depending on the application.", "attack_possibilities": "SQL injection, XSS, DoS."},
        110: {"service": "POP3", "risk": "High", "vulnerabilities": "POP3 transmits passwords and emails in plaintext, vulnerable to sniffing.", "attack_possibilities": "Credential theft, eavesdropping on emails."},
        143: {"service": "IMAP", "risk": "Medium", "vulnerabilities": "IMAP without SSL/TLS sends credentials in plaintext.", "attack_possibilities": "Credential theft, eavesdropping on emails."},
        443: {"service": "HTTPS", "risk": "Low to Medium", "vulnerabilities": "Vulnerabilities can exist in the underlying web application, such as unpatched software or weak encryption protocols.", "attack_possibilities": "Vulnerabilities in the web application (SQL injection, XSS), server misconfigurations."},
        3306: {"service": "MySQL Database", "risk": "High", "vulnerabilities": "Highly dangerous if exposed, susceptible to unauthorized access with weak credentials.", "attack_possibilities": "Credential theft, unauthorized data access, data exfiltration."},
        3389: {"service": "RDP", "risk": "High", "vulnerabilities": "Exposed RDP is a prime target for brute-force attacks, leading to full system compromise.", "attack_possibilities": "Brute-force attacks, unauthorized remote access, complete system compromise."},
        8080: {"service": "HTTP Proxy/Web Server", "risk": "Low to High", "vulnerabilities": "Same vulnerabilities as port 80 apply here, including potential for misconfigured applications.", "attack_possibilities": "Similar to port 80."}
    }

    # Get the base analysis from the dictionary
    analysis = port_vulnerabilities.get(port, {
        "service": "Unknown",
        "risk": "Unknown",
        "vulnerabilities": "This is a non-standard port. Its security depends on the service running on it.",
        "attack_possibilities": "Depends on the running service."
    })
    
    # Enhance the analysis with Nmap's detailed information
    analysis["nmap_product"] = service_info.get('product', 'N/A')
    analysis["nmap_version"] = service_info.get('version', 'N/A')
    analysis["nmap_state"] = service_info.get('state', 'N/A')
    
    return analysis

# --- Step 4: Scan All Networks (Using Advanced Scan) ---
def run_scan(network, familiar_ports):
    """Scan a network using the advanced Nmap-based host scanner."""
    print(f"\n[THREAD] Scanning network: {network}...")
    results = []
    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts_to_scan = list(net.hosts())[:50]  # Limit to first 50 for speed
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(advanced_scan_host, str(host), familiar_ports) for host in hosts_to_scan]
            for future in as_completed(futures):
                host_result = future.result()
                if host_result and host_result.get("open_ports"):
                    results.append(host_result)
    except Exception as e:
        print(f"Error scanning {network}: {e}")
    return results
# image generation function
def generate_network_map(scan_results, local_networks):
    """
    Creates a visual map of the network based on scan results,
    with enhanced structuring and presentation.
    """
    G = nx.Graph()
    
    # 1. Define Node Properties (Colors, Shapes, Sizes)
    local_machine_color = 'skyblue'
    network_color = 'lightgreen'
    device_color = 'salmon'
    
    local_machine_shape = 'o' # Circle
    network_shape = 's'       # Square
    device_shape = 'h'        # Hexagon (or 'o' for circle if preferred)

    # Add a central node for the local machine
    local_ip = "You (Local Machine)"
    G.add_node(local_ip, type="local_machine", color=local_machine_color, shape=local_machine_shape)
    
    # Add nodes for each discovered network
    network_nodes_map = {} # To easily link devices to their network node
    for network in local_networks:
        network_label = f"Network ({network})"
        G.add_node(network_label, type="network", color=network_color, shape=network_shape)
        G.add_edge(local_ip, network_label, relation="part_of")
        network_nodes_map[network.split('/')[0]] = network_label # Store for linking devices
    
    # Add nodes for each host with open ports and link them to their network
    for result in scan_results:
        host = result['host']
        open_ports_count = len(result['open_ports'])
        
        # Determine the color based on the highest risk found for any open port
        # For simplicity, let's just make it a bit darker red if it has open ports
        device_node_color = 'tomato' if open_ports_count > 0 else device_color
        
        G.add_node(host, type="device", open_ports=open_ports_count, 
                   color=device_node_color, shape=device_shape)
        
        # Link the device to the network it belongs to
        for net_prefix, net_label in network_nodes_map.items():
            if host.startswith(net_prefix):
                G.add_edge(host, net_label, relation="member_of")
                break
        
        # Optional: Add edges directly between devices if you had routing info
        # This current script doesn't provide that, so we link to the network

    # 2. Extract node attributes for drawing
    node_colors = [attr['color'] for node, attr in G.nodes(data=True)]
    node_shapes_map = {node: attr['shape'] for node, attr in G.nodes(data=True)}
    node_labels = {node: node for node in G.nodes()} # Use node name as label
    
    # Increase node size for better visibility, possibly based on open ports
    node_sizes = []
    for node, attr in G.nodes(data=True):
        if attr['type'] == 'local_machine':
            node_sizes.append(3000)
        elif attr['type'] == 'network':
            node_sizes.append(2500)
        else: # 'device'
            # Larger size if more open ports, adjust scale as needed
            node_sizes.append(1500 + (attr.get('open_ports', 0) * 100)) 

    # 3. Choose a Layout Algorithm for Better Structure
    # 'spring_layout' is generally good, but can be fine-tuned.
    # 'spectral_layout' is another option for more distinct clusters.
    # 'shell_layout' for concentric circles, good for hierarchical structures.
    # For many nodes, 'kamada_kawai_layout' tries to minimize edge lengths.
    pos = nx.spring_layout(G, k=0.8, iterations=100, seed=42) # k adjusts optimal distance, iterations for stability

    # 4. Drawing the Graph
    plt.figure(figsize=(14, 12)) # Increase figure size for more space
    
    # Draw nodes
    # For different shapes, we need to draw each shape type separately
    for shape in set(node_shapes_map.values()):
        nodes_of_shape = [node for node, s in node_shapes_map.items() if s == shape]
        nx.draw_networkx_nodes(G, pos, nodelist=nodes_of_shape, 
                               node_color=[G.nodes[n]['color'] for n in nodes_of_shape], 
                               node_shape=shape,
                               node_size=[node_sizes[list(G.nodes()).index(n)] for n in nodes_of_shape], # Get size for current node
                               alpha=0.9)

    # Draw edges
    nx.draw_networkx_edges(G, pos, edge_color='gray', alpha=0.6, width=1.0)
    
    # Draw labels
    nx.draw_networkx_labels(G, pos, labels=node_labels, font_size=8, font_color='black')
    
    # 5. Add Legend (Optional but recommended for clarity)
    legend_handles = [
        plt.Line2D([0], [0], marker='o', color='w', label='Local Machine', 
                   markerfacecolor=local_machine_color, markersize=10),
        plt.Line2D([0], [0], marker='s', color='w', label='Network Segment', 
                   markerfacecolor=network_color, markersize=10),
        plt.Line2D([0], [0], marker='h', color='w', label='Discovered Device', 
                   markerfacecolor=device_color, markersize=10),
        plt.Line2D([0], [0], marker='h', color='w', label='Device (Open Ports)', 
                   markerfacecolor='tomato', markersize=10) # Differentiate devices with open ports
    ]
    plt.legend(handles=legend_handles, loc='upper left', bbox_to_anchor=(1, 1))

    # 6. Final Touches
    plt.title("Enhanced Network Topology Map", size=15)
    plt.axis('off') # Hide axes
    plt.tight_layout() # Adjust layout to prevent labels overlapping
    
    plt.savefig("enhanced_network_map.png", dpi=300, bbox_inches='tight') # High resolution, tight bounds
    print("\nEnhanced network map saved to enhanced_network_map.png")
    plt.close() # Close the plot to prevent it from displaying in a window

# --- Step 6: Main Execution Loop for Real-Time Monitoring ---
if __name__ == "__main__":
    print("Ultra-Fast AI-Agent Vulnerability Scanner (Real-Time)")
    print("-----------------------------------------------------")
    
    familiar_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080]
    scan_interval_minutes = 5  # Scan every 5 minutes

    while True:
        print(f"\n[INFO] Starting new scan cycle at {time.ctime()}...")
        
        local_networks = get_local_networks()
        if not local_networks:
            print("No active local network interfaces found.")
            time.sleep(scan_interval_minutes * 60)
            continue
        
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
            
            # Generate and save the network map
            generate_network_map(all_results, local_networks)

        print(f"\n[INFO] Scan cycle finished. Waiting for {scan_interval_minutes} minutes...")
        time.sleep(scan_interval_minutes * 60)