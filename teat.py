import psutil
import socket
import ipaddress
import json
import time
import networkx as nx
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches 
from concurrent.futures import ThreadPoolExecutor, as_completed
import nmap

# --- Step 1: Identify Wi-Fi Network ---
def get_local_networks():
    """Identifies and returns all active local network addresses, specifically for Wi-Fi."""
    networks = []
    
    # Get all network interfaces and their addresses
    interfaces = psutil.net_if_addrs()
    
    # Heuristically determine the Wi-Fi interface name
    # Common names for Wi-Fi adapters include "Wi-Fi", "wlan0", "en1", "wlpXsY" etc.
    wifi_iface_name = None
    for iface_name, addrs in interfaces.items():
        if "wi-fi" in iface_name.lower() or "wlan" in iface_name.lower() or "en1" in iface_name.lower():
            wifi_iface_name = iface_name
            break
    
    if not wifi_iface_name:
        print("Could not find a Wi-Fi network interface.")
        return []

    # Get the addresses for the identified Wi-Fi interface
    addresses = interfaces.get(wifi_iface_name, [])
    
    for addr_info in addresses:
        if addr_info.family == socket.AF_INET:
            ip_address = addr_info.address
            netmask = addr_info.netmask
            
            # Ensure it's not a loopback and is a private IP address
            if not ip_address.startswith("127.") and ipaddress.ip_address(ip_address).is_private:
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

    analysis = port_vulnerabilities.get(port, {
        "service": "Unknown",
        "risk": "Unknown",
        "vulnerabilities": "This is a non-standard port. Its security depends on the service running on it.",
        "attack_possibilities": "Depends on the running service."
    })
    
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
        hosts_to_scan = list(net.hosts())[:50]
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(advanced_scan_host, str(host), familiar_ports) for host in hosts_to_scan]
            for future in as_completed(futures):
                host_result = future.result()
                if host_result and host_result.get("open_ports"):
                    results.append(host_result)
    except Exception as e:
        print(f"Error scanning {network}: {e}")
    return results

# --- Step 5: Network Visualization ---
def generate_network_map(scan_results, local_networks):
    """
    Creates a highly structured and visually enhanced network map based on scan results,
    with improved alignment and more distinct visual elements.
    """
    G = nx.Graph()
    
    # --- Define Node Properties (Colors, Shapes, Sizes) ---
    # Colors for different node types
    local_machine_color = '#64B5F6' # Light Blue
    network_segment_color = '#81C784' # Light Green
    device_no_ports_color = '#FFCC80' # Light Orange
    device_open_ports_color = '#E57373' # Light Red (more prominent)
    
    # Shapes for different node types
    local_machine_shape = 'o' # Circle for your machine
    network_segment_shape = 's' # Square for network segment
    device_shape = 'D' # Diamond for a discovered device (more distinct than hexagon)

    # Add a central node for the local machine
    local_ip_node = "You (Local Machine)"
    G.add_node(local_ip_node, type="local_machine", color=local_machine_color, shape=local_machine_shape, size=4000)
    
    # Add nodes for each discovered network
    network_nodes_map = {} # To easily link devices to their network node
    for network in local_networks:
        network_label = f"Network ({network})"
        G.add_node(network_label, type="network_segment", color=network_segment_color, shape=network_segment_shape, size=3000)
        G.add_edge(local_ip_node, network_label, relation="connected_to", color='gray', weight=1)
        network_nodes_map[network.split('/')[0]] = network_label # Store for linking devices
    
    # Add nodes for each host with open ports and link them to their network
    for result in scan_results:
        host = result['host']
        open_ports_count = len(result['open_ports'])
        
        # Assign color based on open ports
        device_node_color = device_open_ports_color if open_ports_count > 0 else device_no_ports_color
        
        # Assign a size that scales with the number of open ports for emphasis
        device_node_size = 1000 + (open_ports_count * 200) # Base size + 200 per open port
        
        G.add_node(host, type="device", open_ports=open_ports_count, 
                   color=device_node_color, shape=device_shape, size=device_node_size)
        
        # Link the device to the network it belongs to
        for net_prefix, net_label in network_nodes_map.items():
            if host.startswith(net_prefix):
                G.add_edge(host, net_label, relation="member_of", color='darkgray', weight=0.8)
                break
        # If no network found, link directly to local machine (less likely with current filtering)
        # else:
        #    G.add_edge(local_ip_node, host, relation="directly_seen", color='lightcoral', weight=0.5)

    # --- Prepare Drawing Attributes ---
    # Extract attributes for drawing functions
    node_colors = [G.nodes[n]['color'] for n in G.nodes()]
    node_sizes = [G.nodes[n]['size'] for n in G.nodes()]
    node_shapes = {node: G.nodes[node]['shape'] for node in G.nodes()}
    node_labels = {node: node for node in G.nodes()} # Use node name as label

    edge_colors = [G.edges[u, v]['color'] for u, v in G.edges()]
    edge_weights = [G.edges[u, v]['weight'] for u, v in G.edges()]

    # --- Choose a Layout Algorithm for Better Structure ---
    # 'circular_layout' works well for showing nodes around a central point.
    # 'shell_layout' for concentric circles, good for hierarchical structures.
    # 'spring_layout' (default) often requires fine-tuning.
    # For a more radial, spread-out look, 'fruchterman_reingold_layout' can be good.
    
    # Let's try a radial layout for a central network segment with devices around it.
    # This needs careful setup if there are multiple network segments.
    # For simplicity, if only one network, a radial layout can be very neat.
    
    if len(local_networks) == 1:
        # Use a radial layout if there's one main network segment
        center_node = f"Network ({local_networks[0]})"
        pos = nx.spring_layout(G, k=0.8, iterations=150, seed=42) # Start with spring for initial spread
        pos = nx.rescale_layout_dict(pos, scale=1.5) # Rescale to spread out more
        # Then adjust for a radial effect if desired
        # radial_pos = nx.circular_layout(G.subgraph(network_nodes_map.values()), scale=0.5)
        # For a single network, spring layout with fine-tuning is often sufficient
    else:
        # For multiple networks, spring layout with good tuning is generally robust
        pos = nx.spring_layout(G, k=1.0, iterations=200, seed=42) # Increased k and iterations for more spread and stability
        pos = nx.rescale_layout_dict(pos, scale=1.5) # Rescale to spread out more
        
    # --- Drawing the Graph ---
    plt.figure(figsize=(16, 14)) # Even larger figure size
    
    # Draw nodes for each shape type
    for shape in set(node_shapes.values()):
        nodes_of_this_shape = [node for node, s in node_shapes.items() if s == shape]
        nx.draw_networkx_nodes(G, pos, nodelist=nodes_of_this_shape, 
                               node_color=[G.nodes[n]['color'] for n in nodes_of_this_shape], 
                               node_shape=shape,
                               node_size=[G.nodes[n]['size'] for n in nodes_of_this_shape],
                               alpha=0.9, edgecolors='black', linewidths=0.5) # Added black outline

    # Draw edges
    nx.draw_networkx_edges(G, pos, edge_color=edge_colors, width=edge_weights, alpha=0.6, style='--') # Dashed edges
    
    # Draw labels
    # Adjust label positions slightly to prevent overlap with nodes
    label_pos = {k: [v[0], v[1] - 0.03] for k, v in pos.items()} # Shift labels down slightly
    nx.draw_networkx_labels(G, label_pos, labels=node_labels, font_size=7, font_color='black', font_weight='bold')
    
    # --- Custom Legend ---
    legend_handles = [
        mpatches.Patch(color=local_machine_color, label='Local Machine (You)'),
        mpatches.Patch(color=network_segment_color, label='Network Segment'),
        mpatches.Patch(color=device_no_ports_color, label='Discovered Device (No Open Ports)'),
        mpatches.Patch(color=device_open_ports_color, label='Discovered Device (Open Ports)')
    ]
    plt.legend(handles=legend_handles, loc='upper left', bbox_to_anchor=(1.02, 1), borderaxespad=0.)

    # --- Final Touches ---
    plt.title("Enhanced Network Topology Map", size=18, weight='bold')
    plt.axis('off') # Hide axes
    plt.tight_layout(rect=[0, 0, 0.95, 1]) # Adjust layout for legend
    
    # Save with higher resolution and tight bounding box
    plt.savefig("enhanced_network_map.png", dpi=400, bbox_inches='tight')
    print("\nEnhanced network map saved to enhanced_network_map.png")
    plt.close() # Close the plot to prevent it from displaying in a window

# --- Step 6: Main Execution Loop for Real-Time Monitoring ---
if __name__ == "__main__":
    print("Ultra-Fast AI-Agent Vulnerability Scanner (Real-Time)")
    print("-----------------------------------------------------")
    
    familiar_ports = [21, 22, 23, 25, 53, 67, 80, 110, 135, 143, 443, 3306, 3389, 8080]
    scan_interval_minutes = 5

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
            
            generate_network_map(all_results, local_networks)

        print(f"\n[INFO] Scan cycle finished. Waiting for {scan_interval_minutes} minutes...")
        time.sleep(scan_interval_minutes * 60)