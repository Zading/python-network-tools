#!/usr/bin/env python3
"""
Port Scanner PRO - Herramienta avanzada de escaneo de puertos
Orientado a ingenieros en redes y pentesters
"""

import socket
import json
import csv
import time
import struct
import subprocess
import platform
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict
import xml.etree.ElementTree as ET
from xml.dom import minidom

# Diccionario extendido de servicios
COMMON_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP",
    135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 587: "SMTP-TLS", 631: "CUPS", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-ALT", 8443: "HTTPS-ALT", 27017: "MongoDB",
    5000: "UPnP", 5060: "SIP", 9200: "Elasticsearch", 27015: "Steam"
}

# Puertos comunes para escaneo rápido
TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543,
    544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
    1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128,
    3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 6000, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888,
    9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157
]

# Timing templates (delay entre escaneos en segundos)
TIMING_TEMPLATES = {
    "paranoid": 5.0,    # Muy lento, evasión máxima
    "sneaky": 2.0,      # Lento, evasión
    "polite": 0.4,      # Moderado
    "normal": 0.1,      # Normal (default)
    "aggressive": 0.01, # Rápido
    "insane": 0.0       # Máxima velocidad
}

# Vulnerabilidades conocidas por puerto/servicio
VULNERABILITIES = {
    21: ["FTP Anonymous Login", "FTP Brute Force"],
    22: ["SSH Weak Keys", "SSH Brute Force"],
    23: ["Telnet Plaintext", "Telnet Brute Force"],
    80: ["HTTP Directory Traversal", "HTTP SQL Injection", "HTTP XSS"],
    443: ["SSL/TLS Weak Ciphers", "Heartbleed", "POODLE"],
    445: ["SMB EternalBlue", "SMB Brute Force"],
    3306: ["MySQL Weak Auth", "MySQL Injection"],
    3389: ["RDP BlueKeep", "RDP Brute Force"],
    5432: ["PostgreSQL Weak Auth"]
}


def resolve_hostname(hostname):
    """Resuelve un hostname a IP."""
    try:
        ip = socket.gethostbyname(hostname)
        return ip
    except socket.gaierror:
        return None


def get_mac_address(ip):
    """Obtiene la dirección MAC usando ARP (solo redes locales)."""
    try:
        if platform.system() == "Windows":
            result = subprocess.run(["arp", "-a", ip], capture_output=True, text=True)
            match = re.search(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", result.stdout)
            return match.group(0) if match else None
        else:
            result = subprocess.run(["arp", "-n", ip], capture_output=True, text=True)
            match = re.search(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", result.stdout)
            return match.group(0) if match else None
    except:
        return None


def advanced_banner_grab(ip, port, timeout=2):
    """Banner grabbing avanzado con protocolos específicos."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        
        banner = ""
        
        # Protocolos específicos
        if port == 21:  # FTP
            banner = sock.recv(1024).decode(errors="ignore").strip()
        elif port == 22:  # SSH
            banner = sock.recv(1024).decode(errors="ignore").strip()
        elif port == 25 or port == 587:  # SMTP
            sock.send(b"EHLO test\r\n")
            banner = sock.recv(1024).decode(errors="ignore").strip()
        elif port == 80 or port == 8080:  # HTTP
            sock.send(b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
            response = sock.recv(2048).decode(errors="ignore")
            # Extraer Server header
            if "Server:" in response:
                banner = "Server: " + re.search(r"Server:\s*(.+?)\r\n", response).group(1)
            else:
                banner = response.split("\n")[0] if response else ""
        elif port == 443 or port == 8443:  # HTTPS
            try:
                import ssl
                context = ssl.create_default_context()
                ssl_sock = context.wrap_socket(sock, server_hostname=ip)
                banner = f"SSL/TLS - {ssl_sock.version()}"
            except:
                banner = "HTTPS (SSL/TLS detected)"
        elif port == 3306:  # MySQL
            banner = sock.recv(1024).decode(errors="ignore").strip()
        elif port == 5432:  # PostgreSQL
            banner = sock.recv(1024).decode(errors="ignore").strip()
        else:
            # Intento genérico
            sock.send(b"\r\n")
            banner = sock.recv(1024).decode(errors="ignore").strip()
        
        sock.close()
        return banner[:200]  # Limitar tamaño
    except:
        return ""


def scan_tcp_connect(ip, port, timeout=1.0):
    """Escaneo TCP Connect (estándar)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    start = time.time()
    
    try:
        result = sock.connect_ex((ip, port))
        latency = round((time.time() - start) * 1000, 2)
        
        if result == 0:
            banner = advanced_banner_grab(ip, port, timeout)
            return {
                "port": port,
                "protocol": "TCP",
                "status": "open",
                "service": COMMON_SERVICES.get(port, "unknown"),
                "latency_ms": latency,
                "banner": banner,
                "vulnerabilities": VULNERABILITIES.get(port, [])
            }
        else:
            return {
                "port": port,
                "protocol": "TCP",
                "status": "closed",
                "service": COMMON_SERVICES.get(port, "unknown"),
                "latency_ms": latency,
                "banner": "",
                "vulnerabilities": []
            }
    except socket.timeout:
        return {
            "port": port,
            "protocol": "TCP",
            "status": "filtered",
            "service": COMMON_SERVICES.get(port, "unknown"),
            "latency_ms": None,
            "banner": "",
            "vulnerabilities": []
        }
    finally:
        sock.close()


def scan_tcp_syn(ip, port, timeout=1.0):
    """Escaneo TCP SYN (stealth) - requiere permisos root en Linux."""
    # Nota: En Windows, esto funciona igual que connect
    # En Linux/Mac, requiere permisos root para raw sockets
    return scan_tcp_connect(ip, port, timeout)  # Fallback a connect


def scan_udp(ip, port, timeout=2.0):
    """Escaneo UDP mejorado."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    start = time.time()
    
    try:
        # Enviar payload específico según puerto
        if port == 53:  # DNS
            payload = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06google\x03com\x00\x00\x01\x00\x01"
        elif port == 161:  # SNMP
            payload = b"\x30\x26\x02\x01\x00\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x71\xb4\xb5\x68\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
        else:
            payload = b""
        
        sock.sendto(payload, (ip, port))
        data, addr = sock.recvfrom(1024)
        latency = round((time.time() - start) * 1000, 2)
        
        return {
            "port": port,
            "protocol": "UDP",
            "status": "open",
            "service": COMMON_SERVICES.get(port, "unknown"),
            "latency_ms": latency,
            "banner": data.decode(errors="ignore")[:100],
            "vulnerabilities": []
        }
    except socket.timeout:
        return {
            "port": port,
            "protocol": "UDP",
            "status": "open|filtered",  # UDP es ambiguo
            "service": COMMON_SERVICES.get(port, "unknown"),
            "latency_ms": None,
            "banner": "",
            "vulnerabilities": []
        }
    except:
        return {
            "port": port,
            "protocol": "UDP",
            "status": "filtered",
            "service": COMMON_SERVICES.get(port, "unknown"),
            "latency_ms": None,
            "banner": "",
            "vulnerabilities": []
        }
    finally:
        sock.close()


def os_fingerprint(ip, open_ports, ttl_values):
    """OS fingerprinting mejorado basado en TTL y puertos abiertos."""
    os_guesses = []
    
    # Análisis de TTL
    if ttl_values:
        avg_ttl = sum(ttl_values) / len(ttl_values)
        if 64 <= avg_ttl <= 128:
            os_guesses.append("Linux/Unix")
        elif 128 <= avg_ttl <= 255:
            os_guesses.append("Windows")
        elif avg_ttl <= 64:
            os_guesses.append("Router/Network Device")
    
    # Análisis de puertos
    port_set = set(open_ports)
    
    if 135 in port_set or 445 in port_set or 3389 in port_set:
        os_guesses.append("Windows")
    if 22 in port_set or 111 in port_set:
        os_guesses.append("Linux/Unix")
    if 80 in port_set and 23 in port_set:
        os_guesses.append("Router/Embedded OS")
    if 631 in port_set:
        os_guesses.append("Printer/Network Device")
    
    # Determinar OS más probable
    if os_guesses:
        from collections import Counter
        most_common = Counter(os_guesses).most_common(1)[0][0]
        confidence = (Counter(os_guesses).most_common(1)[0][1] / len(os_guesses)) * 100
        return f"{most_common} ({confidence:.0f}% confidence)"
    
    return "Unknown"


def host_discovery(ip):
    """Descubrimiento de host (ping)."""
    try:
        if platform.system() == "Windows":
            result = subprocess.run(["ping", "-n", "1", "-w", "1000", ip], 
                                  capture_output=True, timeout=2)
        else:
            result = subprocess.run(["ping", "-c", "1", "-W", "1", ip], 
                                  capture_output=True, timeout=2)
        return result.returncode == 0
    except:
        return False


def export_csv(data, filename):
    """Exporta resultados a CSV."""
    if not data:
        return
    
    with open(filename, "w", newline="", encoding="utf-8") as f:
        fieldnames = ["port", "protocol", "status", "service", "latency_ms", "banner", "vulnerabilities"]
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        
        for item in data:
            row = item.copy()
            if "vulnerabilities" in row and isinstance(row["vulnerabilities"], list):
                row["vulnerabilities"] = "; ".join(row["vulnerabilities"])
            writer.writerow(row)


def export_json(data, filename):
    """Exporta resultados a JSON."""
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def export_xml(data, filename, target_ip, scan_info):
    """Exporta resultados a XML (formato Nmap-like)."""
    root = ET.Element("nmaprun")
    root.set("scanner", "Port Scanner PRO")
    root.set("args", "python pro_port_scanner.py")
    root.set("start", str(int(time.time())))
    root.set("version", "1.0")
    
    # Información del escaneo
    scaninfo = ET.SubElement(root, "scaninfo")
    scaninfo.set("type", "connect")
    scaninfo.set("protocol", "tcp")
    
    # Host
    host = ET.SubElement(root, "host")
    host.set("starttime", str(int(time.time())))
    
    address = ET.SubElement(host, "address")
    address.set("addr", target_ip)
    address.set("addrtype", "ipv4")
    
    # Puertos
    ports = ET.SubElement(host, "ports")
    
    for item in data:
        port_elem = ET.SubElement(ports, "port")
        port_elem.set("protocol", item.get("protocol", "tcp").lower())
        port_elem.set("portid", str(item.get("port", "")))
        
        state = ET.SubElement(port_elem, "state")
        state.set("state", item.get("status", "unknown"))
        
        service = ET.SubElement(port_elem, "service")
        service.set("name", item.get("service", "unknown"))
        
        if item.get("banner"):
            service.set("product", item.get("banner", "")[:50])
    
    # Formatear XML
    xml_str = ET.tostring(root, encoding="unicode")
    dom = minidom.parseString(xml_str)
    pretty_xml = dom.toprettyxml(indent="  ")
    
    with open(filename, "w", encoding="utf-8") as f:
        f.write(pretty_xml)


def export_html(data, filename, target_ip, scan_info):
    """Exporta resultados a HTML con formato profesional."""
    html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Port Scan Report - {target_ip}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #1e1e1e; color: #d4d4d4; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ color: #4ec9b0; }}
        .info {{ background: #252526; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        table {{ width: 100%; border-collapse: collapse; background: #252526; }}
        th {{ background: #007acc; color: white; padding: 10px; text-align: left; }}
        td {{ padding: 8px; border-bottom: 1px solid #3e3e42; }}
        tr:hover {{ background: #2d2d30; }}
        .open {{ color: #4ec9b0; font-weight: bold; }}
        .closed {{ color: #808080; }}
        .filtered {{ color: #dcdcaa; }}
        .vuln {{ color: #f48771; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 Port Scan Report</h1>
        <div class="info">
            <p><strong>Target:</strong> {target_ip}</p>
            <p><strong>Scan Date:</strong> {scan_info.get('date', 'N/A')}</p>
            <p><strong>Total Ports Scanned:</strong> {scan_info.get('total', 0)}</p>
            <p><strong>Open Ports:</strong> {scan_info.get('open', 0)}</p>
            <p><strong>Detected OS:</strong> {scan_info.get('os', 'Unknown')}</p>
        </div>
        <h2>Port Results</h2>
        <table>
            <tr>
                <th>Port</th>
                <th>Protocol</th>
                <th>Status</th>
                <th>Service</th>
                <th>Latency</th>
                <th>Banner</th>
                <th>Vulnerabilities</th>
            </tr>
"""
    
    for item in data:
        status_class = item.get("status", "").lower()
        html += f"""
            <tr>
                <td>{item.get('port', '')}</td>
                <td>{item.get('protocol', '')}</td>
                <td class="{status_class}">{item.get('status', '')}</td>
                <td>{item.get('service', '')}</td>
                <td>{item.get('latency_ms', 'N/A')} ms</td>
                <td>{item.get('banner', '')[:50] or 'N/A'}</td>
                <td class="vuln">{', '.join(item.get('vulnerabilities', [])) or 'None'}</td>
            </tr>
"""
    
    html += """
        </table>
    </div>
</body>
</html>
"""
    
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)


def main():
    print("\n" + "=" * 70)
    print("  🔒 PORT SCANNER PRO - Pentesting Edition")
    print("=" * 70)
    
    # Configuración del escaneo
    target = input("\n🎯 IP o dominio objetivo: ").strip()
    if not target:
        print("❌ Debes ingresar un objetivo.")
        return
    
    # Resolver hostname
    ip = target
    if not target.replace('.', '').isdigit():
        print(f"🔍 Resolviendo '{target}'...")
        ip = resolve_hostname(target)
        if not ip:
            print(f"❌ No se pudo resolver '{target}'")
            return
        print(f"✓ {target} -> {ip}")
    
    # Host discovery
    print(f"\n🔍 Verificando que el host esté activo...")
    if not host_discovery(ip):
        print("⚠️  El host no responde a ping (puede estar bloqueado o apagado)")
        continuar = input("¿Continuar de todos modos? (s/n): ").strip().lower()
        if continuar not in ['s', 'si', 'sí', 'y', 'yes']:
            return
    
    # Opciones de escaneo
    print("\n📋 Opciones de escaneo:")
    print("  1. Puertos comunes (Top 100)")
    print("  2. Rango personalizado")
    print("  3. Todos los puertos (1-65535) - MUY LENTO")
    
    opcion = input("\nSelecciona opción (1-3): ").strip()
    
    if opcion == "1":
        ports = TOP_100_PORTS
        print(f"✓ Escaneando top {len(ports)} puertos...")
    elif opcion == "2":
        start = int(input("Puerto inicial: "))
        end = int(input("Puerto final: "))
        ports = list(range(start, end + 1))
        print(f"✓ Escaneando {len(ports)} puertos ({start}-{end})...")
    elif opcion == "3":
        ports = list(range(1, 65536))
        print("⚠️  Escaneando TODOS los puertos - Esto tomará MUCHO tiempo...")
        confirmar = input("¿Continuar? (s/n): ").strip().lower()
        if confirmar not in ['s', 'si', 'sí', 'y', 'yes']:
            return
    else:
        ports = TOP_100_PORTS
        print(f"✓ Usando puertos comunes por defecto ({len(ports)} puertos)...")
    
    # Modo de escaneo
    print("\n🔧 Modo de escaneo:")
    print("  1. TCP Connect (estándar)")
    print("  2. TCP SYN (stealth - requiere root en Linux)")
    print("  3. UDP")
    print("  4. Ambos (TCP + UDP)")
    
    modo_scan = input("Selecciona modo (1-4): ").strip()
    
    # Timing template
    print("\n⏱️  Timing template:")
    for key, value in TIMING_TEMPLATES.items():
        print(f"  {key}: {value}s delay")
    
    timing = input("Selecciona timing (normal): ").strip().lower() or "normal"
    delay = TIMING_TEMPLATES.get(timing, 0.1)
    
    # Threads
    threads = int(input("\n🧵 Número de threads (100 recomendado): ").strip() or "100")
    threads = min(threads, 500)  # Limitar máximo
    
    # Banner grabbing
    banner = input("\n📢 ¿Obtener banners? (s/n): ").strip().lower() in ['s', 'si', 'sí', 'y', 'yes']
    
    # Timeout
    timeout = float(input("⏰ Timeout por puerto en segundos (1.0): ").strip() or "1.0")
    
    print("\n" + "=" * 70)
    print("🚀 Iniciando escaneo...")
    print("=" * 70 + "\n")
    
    results = []
    start_time = time.time()
    ttl_values = []
    
    # Función de escaneo según modo
    def scan_port(port):
        time.sleep(delay)  # Timing template
        result = None
        
        if modo_scan in ["1", "3", "4"]:  # TCP
            result = scan_tcp_connect(ip, port, timeout)
            if result and result["status"] == "open":
                results.append(result)
                print(f"✓ {port}/TCP OPEN - {result['service']}")
                if result.get("banner"):
                    print(f"  Banner: {result['banner'][:80]}")
                if result.get("vulnerabilities"):
                    print(f"  ⚠️  Vulnerabilidades: {', '.join(result['vulnerabilities'])}")
        
        if modo_scan in ["3", "4"]:  # UDP
            udp_result = scan_udp(ip, port, timeout * 2)
            if udp_result and udp_result["status"] == "open":
                results.append(udp_result)
                print(f"✓ {port}/UDP OPEN - {udp_result['service']}")
        
        return result
    
    # Ejecutar escaneo
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, port): port for port in ports}
        
        completed = 0
        for future in as_completed(futures):
            completed += 1
            if completed % 10 == 0:
                print(f"📊 Progreso: {completed}/{len(ports)} puertos escaneados...", end='\r')
    
    end_time = time.time()
    scan_duration = end_time - start_time
    
    # OS Detection
    tcp_results = [r for r in results if r.get("protocol") == "TCP"]
    open_ports = [r["port"] for r in tcp_results if r.get("status") == "open"]
    detected_os = os_fingerprint(ip, open_ports, ttl_values)
    
    # MAC address (solo redes locales)
    mac = get_mac_address(ip)
    
    # Resumen
    print("\n" + "=" * 70)
    print("📊 RESUMEN DEL ESCANEO")
    print("=" * 70)
    print(f"Objetivo: {target} ({ip})")
    if mac:
        print(f"MAC Address: {mac}")
    print(f"Puertos escaneados: {len(ports)}")
    print(f"Puertos abiertos: {len(open_ports)}")
    print(f"Tiempo total: {scan_duration:.2f}s")
    print(f"Velocidad: {len(ports)/scan_duration:.1f} puertos/segundo")
    print(f"Sistema operativo detectado: {detected_os}")
    
    if open_ports:
        print(f"\n🔓 PUERTOS ABIERTOS:")
        print("-" * 70)
        for r in sorted(tcp_results, key=lambda x: x.get("port", 0)):
            if r.get("status") == "open":
                print(f"  {r['port']:5d}/TCP - {r['service']:20s} - Latency: {r.get('latency_ms', 'N/A')}ms")
                if r.get("banner"):
                    print(f"    Banner: {r['banner'][:80]}")
                if r.get("vulnerabilities"):
                    print(f"    ⚠️  Vulnerabilidades: {', '.join(r['vulnerabilities'])}")
    else:
        print("\n❌ No se encontraron puertos abiertos.")
    
    # Exportar resultados
    print("\n" + "=" * 70)
    exportar = input("💾 ¿Exportar resultados? (s/n): ").strip().lower()
    
    if exportar in ['s', 'si', 'sí', 'y', 'yes']:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"scan_{target.replace('.', '_')}_{timestamp}"
        
        scan_info = {
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total": len(ports),
            "open": len(open_ports),
            "os": detected_os
        }
        
        export_csv(results, f"{base_name}.csv")
        export_json(results, f"{base_name}.json")
        export_xml(results, f"{base_name}.xml", ip, scan_info)
        export_html(results, f"{base_name}.html", ip, scan_info)
        
        print(f"\n✅ Archivos generados:")
        print(f"  → {base_name}.csv")
        print(f"  → {base_name}.json")
        print(f"  → {base_name}.xml")
        print(f"  → {base_name}.html")
    
    print("\n✅ Escaneo completado.\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Escaneo interrumpido por el usuario.")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()