import subprocess
import platform
import time
import ipaddress
import re
import socket
import threading
import urllib.request
import urllib.error
import json
import os
from datetime import datetime
from queue import Queue

def ping_host(host, attempts=2, packet_size=32, fast_mode=False):
    """
    Realiza un ping a un host.
    Retorna True si responde en al menos un intento, False si no.
    También retorna el tiempo de respuesta promedio en ms y el TTL.
    
    Args:
        host: IP a escanear
        attempts: Número de intentos (reducido para velocidad)
        packet_size: Tamaño del paquete
        fast_mode: Si es True, solo 1 intento rápido
    
    Returns:
        (is_alive, latency, ttl) o (False, None, None)
    """
    is_windows = platform.system().lower() == "windows"
    param = "-n" if is_windows else "-c"
    timeout_param = "-w" if is_windows else "-W"
    
    # Timeout más corto para modo rápido
    if fast_mode:
        timeout_value = "1000" if is_windows else "1"
        max_attempts = 1
    else:
        timeout_value = "1500" if is_windows else "1.5"
        max_attempts = attempts
    
    latencies = []
    ttls = []
    
    # Intentar múltiples veces para mayor contundencia
    for attempt in range(max_attempts):
        try:
            if is_windows:
                cmd = ["ping", param, "1", timeout_param, timeout_value, "-l", str(packet_size), host]
            else:
                cmd = ["ping", param, "1", timeout_param, timeout_value, "-s", str(packet_size), host]
            
            output = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=2  # Timeout del proceso reducido
            )

            if output.returncode == 0:
                latency = extract_latency(output.stdout, is_windows)
                ttl = extract_ttl(output.stdout, is_windows)
                if latency is not None:
                    latencies.append(latency)
                if ttl is not None:
                    ttls.append(ttl)
                # Si al menos un ping funciona, el host está activo
                avg_latency = sum(latencies) / len(latencies) if latencies else None
                avg_ttl = sum(ttls) / len(ttls) if ttls else None
                return True, avg_latency, avg_ttl

        except subprocess.TimeoutExpired:
            continue
        except Exception:
            continue
    
    # Si ningún intento funcionó y no es modo rápido, probar con tamaño de paquete más pequeño
    if not fast_mode and packet_size > 32:
        return ping_host(host, attempts=1, packet_size=32, fast_mode=True)
    
    return False, None, None


def extract_latency(output_text, is_windows):
    """
    Extrae el tiempo de respuesta del output del ping.
    """
    try:
        if is_windows:
            # Windows: "Tiempo<1ms" o "Tiempo=5ms" o "Tiempo<1ms TTL=64"
            match = re.search(r'Tiempo[<=<](\d+)ms', output_text)
            if match:
                return int(match.group(1))
        else:
            # Linux/Mac: "time=5.123 ms" o "time<1.000 ms"
            match = re.search(r'time[<=<](\d+\.?\d*)\s*ms', output_text)
            if match:
                return float(match.group(1))
    except:
        pass
    return None


def extract_ttl(output_text, is_windows):
    """
    Extrae el TTL del output del ping.
    """
    try:
        if is_windows:
            # Windows: "TTL=64" o "TTL=128"
            match = re.search(r'TTL[=:](\d+)', output_text, re.IGNORECASE)
            if match:
                return int(match.group(1))
        else:
            # Linux/Mac: "ttl=64" o "ttl=128"
            match = re.search(r'ttl[=:](\d+)', output_text, re.IGNORECASE)
            if match:
                return int(match.group(1))
    except:
        pass
    return None


def get_hostname(ip):
    """
    Obtiene el hostname de una IP usando reverse DNS lookup.
    """
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except:
        return None


def get_mac_address(ip):
    """
    Obtiene la dirección MAC de una IP usando la tabla ARP.
    Optimizado para macOS, Windows y Linux.
    """
    is_windows = platform.system().lower() == "windows"
    is_macos = platform.system().lower() == "darwin"
    
    try:
        if is_windows:
            # Windows: usar arp -a
            result = subprocess.run(
                ["arp", "-a", ip],
                capture_output=True,
                text=True,
                timeout=2
            )
            # Buscar MAC en formato: 192.168.1.1   00-11-22-33-44-55
            match = re.search(r'([0-9a-f]{2}[-:]){5}[0-9a-f]{2}', result.stdout, re.IGNORECASE)
            if match:
                return match.group(0).upper()
        elif is_macos:
            # macOS: usar arp -n (más confiable en macOS)
            result = subprocess.run(
                ["arp", "-n", ip],
                capture_output=True,
                text=True,
                timeout=2
            )
            # Buscar MAC en formato: ? (192.168.1.1) at 00:11:22:33:44:55
            match = re.search(r'([0-9a-f]{2}[:]){5}[0-9a-f]{2}', result.stdout, re.IGNORECASE)
            if match:
                return match.group(0).upper()
        else:
            # Linux: usar arp -n
            result = subprocess.run(
                ["arp", "-n", ip],
                capture_output=True,
                text=True,
                timeout=2
            )
            # Buscar MAC en formato: 00:11:22:33:44:55
            match = re.search(r'([0-9a-f]{2}[:]){5}[0-9a-f]{2}', result.stdout, re.IGNORECASE)
            if match:
                return match.group(0).upper()
    except:
        pass
    return None


def get_os_from_ttl(ttl):
    """
    Intenta inferir el sistema operativo basado en el TTL.
    """
    if ttl is None:
        return "Desconocido"
    
    # TTLs comunes por SO
    if ttl <= 64:
        return "Linux/Unix/macOS/iOS"
    elif ttl <= 128:
        return "Windows"
    elif ttl <= 255:
        return "Router/Switch"
    else:
        return "Desconocido"


def detect_apple_device_type(hostname, mac=None):
    """
    Detecta el tipo de dispositivo Apple basado en el hostname y MAC.
    Retorna el tipo de dispositivo (iPhone, iPad, Mac, Apple Watch, etc.)
    """
    if not hostname:
        return None
    
    hostname_lower = hostname.lower()
    
    # Patrones comunes de hostnames de Apple
    if 'iphone' in hostname_lower or 'iphone' in hostname_lower:
        return "iPhone"
    elif 'ipad' in hostname_lower:
        return "iPad"
    elif 'ipod' in hostname_lower:
        return "iPod"
    elif 'macbook' in hostname_lower:
        return "MacBook"
    elif 'imac' in hostname_lower:
        return "iMac"
    elif 'mac' in hostname_lower and ('mini' in hostname_lower or 'pro' in hostname_lower or 'air' in hostname_lower):
        return "Mac"
    elif 'apple-tv' in hostname_lower or 'appletv' in hostname_lower:
        return "Apple TV"
    elif 'airport' in hostname_lower or 'time-capsule' in hostname_lower:
        return "AirPort/Time Capsule"
    elif 'homepod' in hostname_lower:
        return "HomePod"
    elif 'watch' in hostname_lower:
        return "Apple Watch"
    elif hostname_lower.startswith('apple-') or hostname_lower.startswith('apples-'):
        return "Dispositivo Apple"
    
    return None


# Caché local para vendors (evita peticiones repetidas)
_vendor_cache = {}
_cache_file = "mac_vendor_cache.json"

def load_vendor_cache():
    """Carga el caché de vendors desde archivo si existe."""
    global _vendor_cache
    if os.path.exists(_cache_file):
        try:
            with open(_cache_file, 'r', encoding='utf-8') as f:
                _vendor_cache = json.load(f)
        except:
            _vendor_cache = {}

def save_vendor_cache():
    """Guarda el caché de vendors en archivo."""
    try:
        with open(_cache_file, 'w', encoding='utf-8') as f:
            json.dump(_vendor_cache, f, indent=2, ensure_ascii=False)
    except:
        pass  # Si falla, no es crítico

def get_vendor_from_mac(mac, use_api=True):
    """
    Obtiene el fabricante basado en los primeros 3 octetos de la MAC (OUI).
    Usa API web con caché local para evitar peticiones repetidas.
    
    Args:
        mac: Dirección MAC en cualquier formato
        use_api: Si True, intenta usar API web; si False, solo usa caché local
    
    Returns:
        Nombre del fabricante o None si no se encuentra
    """
    if not mac:
        return None
    
    # Convertir a formato estándar (sin guiones/dois puntos)
    mac_clean = mac.replace('-', '').replace(':', '').upper()
    if len(mac_clean) < 6:
        return None
    
    oui = mac_clean[:6]
    
    # Verificar caché local primero
    if oui in _vendor_cache:
        return _vendor_cache[oui]
    
    # Si no está en caché y no queremos usar API, retornar None
    if not use_api:
        return None
    
    # Intentar obtener de API web
    vendor = get_vendor_from_api(mac_clean)
    
    # Guardar en caché (incluso si es None para evitar peticiones futuras)
    _vendor_cache[oui] = vendor
    
    # Guardar caché en archivo (solo cada 10 nuevas entradas para no saturar disco)
    if len(_vendor_cache) % 10 == 0:
        save_vendor_cache()
    
    return vendor

def get_vendor_from_api(mac):
    """
    Obtiene el vendor de una MAC usando API web.
    Usa múltiples servicios como fallback.
    
    Returns:
        Nombre del fabricante o None si no se encuentra o no hay conexión
    """
    # Formatear MAC para API (con guiones)
    mac_formatted = ':'.join([mac[i:i+2] for i in range(0, len(mac), 2)])
    
    # Lista de APIs a probar (gratuitas, sin autenticación)
    apis = [
        {
            'url': f'https://api.macvendors.com/{mac_formatted}',
            'parse': lambda r: r.strip() if r and r.strip() and not r.strip().startswith('Not Found') else None
        },
        {
            'url': f'https://macvendors.co/api/{mac_formatted}',
            'parse': lambda r: json.loads(r).get('result', {}).get('company', None) if r else None
        }
    ]
    
    for api in apis:
        try:
            req = urllib.request.Request(api['url'])
            req.add_header('User-Agent', 'Mozilla/5.0 (Python MAC Vendor Lookup)')
            
            with urllib.request.urlopen(req, timeout=3) as response:
                data = response.read().decode('utf-8')
                vendor = api['parse'](data)
                
                if vendor and vendor.strip() and vendor.strip() != 'Not Found':
                    return vendor.strip()
        except (urllib.error.URLError, urllib.error.HTTPError) as e:
            # Si es un error de conexión, no intentar más APIs
            if isinstance(e, urllib.error.URLError) and 'Name or service not known' in str(e):
                return None
            continue  # Intentar siguiente API
        except (socket.timeout, json.JSONDecodeError, ValueError):
            continue  # Intentar siguiente API
        except Exception:
            continue
    
    return None

# Cargar caché al importar el módulo
load_vendor_cache()


def parse_network_input(user_input):
    """
    Parsea la entrada del usuario para determinar el rango de IPs a escanear.
    Acepta:
    - CIDR: 192.168.1.0/24
    - Rango: 192.168.1.1-254
    - IP única: 192.168.1.1
    - Múltiples redes separadas por coma: 192.168.1.0/24,192.168.2.0/24
    """
    all_ips = []
    seen_ips = set()

    try:
        # Si hay comas, puede ser múltiples redes
        if ',' in user_input:
            networks = [n.strip() for n in user_input.split(',')]
            for network_input in networks:
                ips = parse_single_network(network_input)
                for ip in ips:
                    if ip not in seen_ips:
                        seen_ips.add(ip)
                        all_ips.append(ip)
            return all_ips
        else:
            return parse_single_network(user_input)
        
    except ValueError as e:
        raise ValueError(f"Formato de red no válido: {e}")


def parse_single_network(user_input):
    """
    Parsea una sola red (CIDR, rango o IP única).
    """
    ips = []

    try:
        # Intentar como CIDR (ej: 192.168.1.0/24)
        if '/' in user_input:
            network = ipaddress.ip_network(user_input, strict=False)
            ips = [str(ip) for ip in network.hosts()]  # Excluye red y broadcast
            return ips
        
        # Intentar como rango (ej: 192.168.1.1-254)
        if '-' in user_input:
            parts = user_input.split('-')
            if len(parts) == 2:
                base_ip = parts[0].strip()
                end_num = int(parts[1].strip())
                
                # Extraer los primeros 3 octetos
                ip_parts = base_ip.split('.')
                if len(ip_parts) == 4:
                    base = '.'.join(ip_parts[:3])
                    start_num = int(ip_parts[3])
                    
                    ips = [f"{base}.{i}" for i in range(start_num, end_num + 1)]
                    return ips
        
        # Intentar como IP única
        ipaddress.ip_address(user_input)
        return [user_input]
        
    except ValueError:
        raise ValueError("Formato de red no válido. Use CIDR (192.168.1.0/24), rango (192.168.1.1-254) o IP única.")


def get_all_local_networks():
    """
    Detecta todas las redes locales activas del sistema (2.4 GHz, 5 GHz, Ethernet, etc.).
    Retorna una lista de redes en formato CIDR.
    """
    networks = []
    is_windows = platform.system().lower() == "windows"
    
    try:
        if is_windows:
            # En Windows, usar ipconfig para obtener todas las interfaces
            result = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            lines = result.stdout.split('\n')
            current_ip = None
            found_mask = False
            
            for i, line in enumerate(lines):
                # Buscar direcciones IPv4
                ip_match = re.search(r'IPv4[^:]*:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line, re.IGNORECASE)
                if ip_match:
                    current_ip = ip_match.group(1)
                    found_mask = False
                    # Ignorar localhost
                    if current_ip.startswith('127.'):
                        continue
                    
                    # Buscar la máscara en las siguientes líneas
                    for j in range(i+1, min(i+6, len(lines))):
                        mask_line = lines[j]
                        if 'máscara' in mask_line.lower() or 'subnet' in mask_line.lower() or 'mask' in mask_line.lower():
                            mask_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', mask_line)
                            if mask_match:
                                mask = mask_match.group(1)
                                try:
                                    # Convertir máscara a prefixlen
                                    mask_parts = mask.split('.')
                                    prefixlen = sum(bin(int(x)).count('1') for x in mask_parts)
                                    network = ipaddress.IPv4Network(f"{current_ip}/{prefixlen}", strict=False)
                                    network_str = str(network)
                                    if network_str not in networks:
                                        networks.append(network_str)
                                    found_mask = True
                                except:
                                    pass
                                break
                    
                    # Si no se encontró máscara, usar /24 por defecto
                    if not found_mask and current_ip:
                        ip_parts = current_ip.split('.')
                        network_base = '.'.join(ip_parts[:3]) + '.0/24'
                        if network_base not in networks:
                            networks.append(network_base)
        else:
            # En Linux/Mac, usar ip addr o ifconfig
            try:
                result = subprocess.run(
                    ["ip", "addr", "show"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                # Parsear la salida de ip addr
                for line in result.stdout.split('\n'):
                    # Buscar líneas con "inet " (IPv4)
                    inet_match = re.search(r'inet\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d+)', line)
                    if inet_match:
                        ip = inet_match.group(1)
                        prefixlen = int(inet_match.group(2))
                        # Ignorar localhost
                        if not ip.startswith('127.'):
                            network = ipaddress.IPv4Network(f"{ip}/{prefixlen}", strict=False)
                            network_str = str(network)
                            if network_str not in networks:
                                networks.append(network_str)
            except:
                # Fallback: método original
                pass
        
        # Si no se encontraron redes con el método específico, usar el método original
        if not networks:
            network = get_local_network()
            if network:
                networks.append(network)
        
        # Eliminar duplicados y ordenar
        unique_networks = []
        seen = set()
        for net in networks:
            if net not in seen:
                seen.add(net)
                unique_networks.append(net)
        
        return unique_networks if unique_networks else None
        
    except Exception as e:
        print(f"Advertencia: Error al detectar redes: {e}")
        # Fallback al método original
        network = get_local_network()
        return [network] if network else None


def get_local_network():
    """
    Detecta automáticamente la red local del sistema (método original para compatibilidad).
    Retorna la red en formato CIDR (ej: 192.168.1.0/24)
    """
    try:
        # Conectar a un servidor externo para determinar la IP local
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0)
        try:
            # No necesita conectarse realmente
            s.connect(('8.8.8.8', 80))
            local_ip = s.getsockname()[0]
        except Exception:
            # Fallback: usar hostname
            local_ip = socket.gethostbyname(socket.gethostname())
        finally:
            s.close()
        
        # Intentar obtener la máscara de red del sistema
        subnet_mask = get_subnet_mask(local_ip)
        
        if subnet_mask:
            # Calcular la red usando la máscara
            ip_obj = ipaddress.IPv4Address(local_ip)
            network = ipaddress.IPv4Network(f"{local_ip}/{subnet_mask}", strict=False)
            return str(network)
        else:
            # Por defecto, asumir /24 (más común en redes domésticas)
            ip_parts = local_ip.split('.')
            network_base = '.'.join(ip_parts[:3]) + '.0/24'
            return network_base

    except Exception as e:
        print(f"Advertencia: No se pudo detectar la red automáticamente: {e}")
        return None


def get_subnet_mask(local_ip):
    """
    Intenta obtener la máscara de subred del sistema.
    """
    is_windows = platform.system().lower() == "windows"
    
    try:
        if is_windows:
            # En Windows, usar ipconfig
            result = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            # Buscar la máscara de subred en la salida
            lines = result.stdout.split('\n')
            for i, line in enumerate(lines):
                if local_ip in line:
                    # Buscar la siguiente línea que contenga "Máscara" o "Subnet"
                    for j in range(i, min(i+5, len(lines))):
                        mask_line = lines[j]
                        if 'máscara' in mask_line.lower() or 'subnet' in mask_line.lower() or 'mask' in mask_line.lower():
                            # Extraer la máscara (formato: 255.255.255.0)
                            mask_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', mask_line)
                            if mask_match:
                                mask = mask_match.group(1)
                                # Convertir máscara a notación CIDR
                                mask_parts = mask.split('.')
                                prefixlen = sum(bin(int(x)).count('1') for x in mask_parts)
                                return prefixlen
        else:
            # En Linux/Mac, usar ip o ifconfig
            try:
                result = subprocess.run(
                    ["ip", "route", "get", "8.8.8.8"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                # Buscar la interfaz y luego obtener su máscara
                # Esto es más complejo, por ahora retornamos None y usamos /24 por defecto
                pass
            except:
                pass
    except Exception:
        pass
    
    return None


def get_user_input():
    """
    Solicita información al usuario sobre la red a escanear.
    Ofrece detección automática de todas las redes locales (2.4 GHz, 5 GHz, Ethernet, etc.).
    """
    print("=" * 60)
    print("  ESCÁNER DE RED - Detección de Hosts Activos")
    print("  (Soporta 2.4 GHz, 5 GHz y todas las interfaces)")
    print("=" * 60)
    
    # Intentar detectar todas las redes automáticamente
    auto_networks = get_all_local_networks()
    
    if auto_networks and len(auto_networks) > 0:
        print(f"\n✓ Redes locales detectadas: {len(auto_networks)}")
        for i, net in enumerate(auto_networks, 1):
            print(f"  {i}. {net}")
        print("\nOpciones:")
        print("  1. Escanear TODAS las redes detectadas (recomendado para 2.4/5 GHz)")
        print("  2. Escanear solo la primera red")
        print("  3. Ingresar red(s) manualmente")
        print("\nFormato manual aceptado:")
        print("  • CIDR: 192.168.1.0/24")
        print("  • Rango: 192.168.1.1-254")
        print("  • IP única: 192.168.1.1")
        print("  • Múltiples: 192.168.1.0/24,192.168.2.0/24")
        print()
        
        choice = input("Seleccione opción (1/2/3) o Enter para todas: ").strip()
        
        if choice == "3" or choice.lower() == "manual":
            user_input = input("\nIngrese la(s) red(es) o rango(s) de IPs a escanear: ").strip()
        elif choice == "2":
            user_input = auto_networks[0]
            print(f"\n✓ Usando red: {auto_networks[0]}")
        else:
            # Escanear todas las redes detectadas
            user_input = ','.join(auto_networks)
            print(f"\n✓ Escaneando {len(auto_networks)} red(es): {', '.join(auto_networks)}")
    else:
        print("\nFormato de entrada aceptado:")
        print("  • CIDR: 192.168.1.0/24")
        print("  • Rango: 192.168.1.1-254")
        print("  • IP única: 192.168.1.1")
        print("  • Múltiples: 192.168.1.0/24,192.168.2.0/24")
        print()
        user_input = input("Ingrese la(s) red(es) o rango(s) de IPs a escanear: ").strip()
    
    while True:
        if not user_input:
            print("Por favor, ingrese un valor válido.")
            if auto_networks and len(auto_networks) > 0:
                user_input = ','.join(auto_networks)
            else:
                user_input = input("Ingrese la red o rango de IPs a escanear: ").strip()
            continue
        
        try:
            ips = parse_network_input(user_input)
            if not ips:
                print("No se encontraron IPs para escanear. Intente de nuevo.")
                user_input = input("Ingrese la red o rango de IPs a escanear: ").strip()
                continue
            
            print(f"\n✓ Se escanearán {len(ips)} direcciones IP")
            print("  (Escaneo en paralelo: hasta 100 IPs simultáneas)")
            print("  (Optimizado para velocidad manteniendo buena detección)")
            print("  (Detecta dispositivos en 2.4 GHz, 5 GHz y todas las interfaces)")
            
            # Preguntar si quiere guardar resultados
            save_file = input("\n¿Desea guardar los resultados en un archivo? (s/n): ").strip().lower()
            save_results = save_file in ['s', 'si', 'sí', 'y', 'yes']
            
            return ips, save_results
            
        except ValueError as e:
            print(f"Error: {e}")
            user_input = input("Ingrese la red o rango de IPs a escanear: ").strip()
            continue


def save_results_to_file(alive_hosts, dead_hosts, total_time, filename=None):
    """
    Guarda los resultados del escaneo en un archivo de texto.
    """
    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"resultados_escaneo_{timestamp}.txt"
    
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=" * 80 + "\n")
            f.write("  RESULTADOS DEL ESCANEO DE RED\n")
            f.write("=" * 80 + "\n")
            f.write(f"Fecha y hora: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Tiempo total de escaneo: {round(total_time, 2)}s\n")
            f.write(f"Total de IPs escaneadas: {len(alive_hosts) + len(dead_hosts)}\n")
            f.write(f"Hosts activos: {len(alive_hosts)}\n")
            f.write(f"Hosts inactivos: {len(dead_hosts)}\n")
            f.write("\n" + "=" * 80 + "\n")
            f.write("HOSTS ACTIVOS:\n")
            f.write("=" * 80 + "\n")
            
            for result in alive_hosts:
                ip = result[0]
                latency = result[1]
                host_info = result[2] if len(result) > 2 else None
                
                # Siempre mostrar la IP, incluso si no hay información adicional
                f.write(f"\nIP: {ip}\n")
                f.write(f"  Estado: Activo\n")
                if latency is not None:
                    f.write(f"  Latencia: {latency:.1f}ms\n")
                if host_info:
                    if host_info.get('hostname'):
                        f.write(f"  Hostname: {host_info['hostname']}\n")
                    if host_info.get('mac'):
                        f.write(f"  MAC Address: {host_info['mac']}\n")
                    if host_info.get('vendor'):
                        f.write(f"  Fabricante: {host_info['vendor']}\n")
                    if host_info.get('os'):
                        f.write(f"  Sistema Operativo: {host_info['os']}\n")
                    if host_info.get('ttl'):
                        f.write(f"  TTL: {host_info['ttl']}\n")
                f.write("-" * 80 + "\n")
            
            if dead_hosts:
                f.write("\n" + "=" * 80 + "\n")
                f.write("HOSTS INACTIVOS:\n")
                f.write("=" * 80 + "\n")
                for host in dead_hosts:
                    f.write(f"✗ {host}\n")
        
        return filename
    except Exception as e:
        print(f"Error al guardar archivo: {e}")
        return None


def get_host_info(ip):
    """
    Recopila información adicional sobre un host.
    Retorna un diccionario con hostname, MAC, vendor, OS.
    """
    info = {
        'hostname': None,
        'mac': None,
        'vendor': None,
        'os': None
    }
    
    # Obtener hostname (puede ser lento, hacerlo en paralelo)
    try:
        info['hostname'] = get_hostname(ip)
    except:
        pass
    
    # Obtener MAC address
    info['mac'] = get_mac_address(ip)
    
    # Obtener vendor de MAC
    if info['mac']:
        info['vendor'] = get_vendor_from_mac(info['mac'])
    
    return info


def scan_worker(ip_queue, results_queue, progress_lock, progress_counter):
    """
    Worker thread que escanea IPs de la cola.
    """
    while True:
        try:
            ip = ip_queue.get(timeout=1)
        except:
            break
        
        is_alive, latency, ttl = ping_host(ip, attempts=2, fast_mode=True)
        
        if is_alive:
            # Obtener información adicional del host
            host_info = get_host_info(ip)
            host_info['ttl'] = ttl
            if ttl:
                host_info['os'] = get_os_from_ttl(ttl)
            results_queue.put(('alive', ip, latency, host_info))
        else:
            results_queue.put(('dead', ip, None, None))
        
        with progress_lock:
            progress_counter[0] += 1
        
        ip_queue.task_done()


def main():
    # Obtener información del usuario
    ips_to_scan, save_results = get_user_input()
    
    print("\n" + "=" * 60)
    print("Iniciando escaneo en paralelo...")
    print("=" * 60 + "\n")

    alive = []
    dead = []
    total_ips = len(ips_to_scan)
    
    # Configurar threading
    num_threads = min(100, total_ips)  # Máximo 100 threads o el número de IPs
    ip_queue = Queue()
    results_queue = Queue()
    progress_lock = threading.Lock()
    progress_counter = [0]  # Usar lista para poder modificar desde threads
    
    # Llenar la cola con las IPs
    for ip in ips_to_scan:
        ip_queue.put(ip)
    
    # Crear y iniciar threads
    threads = []
    for _ in range(num_threads):
        t = threading.Thread(
            target=scan_worker,
            args=(ip_queue, results_queue, progress_lock, progress_counter)
        )
        t.daemon = True
        t.start()
        threads.append(t)

    start = time.time()
    last_progress = 0
    last_update_time = time.time()
    
    # Procesar resultados mientras se escanea
    print("Escaneando en paralelo...\n")
    
    # Procesar resultados mientras los threads trabajan
    processed = 0
    while processed < total_ips:
        # Procesar todos los resultados disponibles
        try:
            while True:
                result_type, ip, latency, host_info = results_queue.get(timeout=0.5)
                processed += 1
                if result_type == 'alive':
                    alive.append((ip, latency, host_info))
                    # Mostrar inmediatamente cuando se encuentra un host - siempre mostrar la IP
                    print(f"\r{' ' * 80}\r", end='')
                    info_str = ""
                    if latency is not None:
                        info_str = f" - Latencia: {latency:.1f}ms"
                    if host_info:
                        if host_info.get('hostname'):
                            info_str += f" ({host_info['hostname']})"
                        if host_info.get('vendor'):
                            info_str += f" [{host_info['vendor']}]"
                    print(f"  ✓ {ip:15s} encontrado{info_str}")
                else:
                    dead.append(ip)
        except:
            # Timeout - actualizar progreso
            current_progress = progress_counter[0]
            if current_progress != last_progress or (time.time() - last_update_time) > 0.5:
                progress = (current_progress / total_ips) * 100
                found = len(alive)
                print(f"\rProgreso: [{current_progress}/{total_ips}] ({progress:.1f}%) - Encontrados: {found}", end='', flush=True)
                last_progress = current_progress
                last_update_time = time.time()
            time.sleep(0.05)  # Pequeña pausa
    
    # Esperar a que terminen todos los threads
    ip_queue.join()
    
    # Procesar cualquier resultado restante
    while not results_queue.empty():
        try:
            result_type, ip, latency, host_info = results_queue.get_nowait()
            if result_type == 'alive':
                alive.append((ip, latency, host_info))
            else:
                dead.append(ip)
        except:
            break

    end = time.time()
    total_time = end - start
    
    # Limpiar línea de progreso
    print("\r" + " " * 80 + "\r", end='')
    
    # Mostrar resultados
    print("\n" + "=" * 60)
    print("  RESULTADOS DEL ESCANEO")
    print("=" * 60)
    print(f"\nTiempo total: {round(total_time, 2)}s")
    print(f"IPs escaneadas: {total_ips}")
    print(f"Hosts activos: {len(alive)} ({len(alive)/total_ips*100:.1f}%)")
    print(f"Hosts inactivos: {len(dead)} ({len(dead)/total_ips*100:.1f}%)")
    print(f"Velocidad: {total_ips/total_time:.1f} IPs/segundo")
    
    if alive:
        print("\n" + "-" * 60)
        print("HOSTS ACTIVOS:")
        print("-" * 60)
        # Ordenar por IP para mejor visualización
        alive_sorted = sorted(alive, key=lambda x: ipaddress.IPv4Address(x[0]))
        for result in alive_sorted:
            ip = result[0]
            latency = result[1]
            host_info = result[2] if len(result) > 2 else None
            
            # Construir línea de información - siempre mostrar IP y latencia si está disponible
            info_parts = []
            if latency is not None:
                info_parts.append(f"Latencia: {latency:.1f}ms")
            else:
                info_parts.append("Activo")
            
            # Agregar información adicional si está disponible
            if host_info:
                if host_info.get('hostname'):
                    info_parts.append(f"Hostname: {host_info['hostname']}")
                if host_info.get('mac'):
                    info_parts.append(f"MAC: {host_info['mac']}")
                if host_info.get('vendor'):
                    info_parts.append(f"Fabricante: {host_info['vendor']}")
                if host_info.get('os'):
                    info_parts.append(f"OS: {host_info['os']}")
            
            info_str = " | ".join(info_parts)
            print(f"  ✓ {ip:15s} - {info_str}")
    
    if dead and len(dead) <= 20:  # Solo mostrar inactivos si son pocos
        print("\n" + "-" * 60)
        print("HOSTS INACTIVOS (primeros 20):")
        print("-" * 60)
        for ip in dead[:20]:
            print(f"  ✗ {ip}")
        if len(dead) > 20:
            print(f"  ... y {len(dead) - 20} más")
    
    # Guardar resultados si se solicitó
    if save_results:
        filename = save_results_to_file(alive, dead, total_time)
        if filename:
            print(f"\n✓ Resultados guardados en: {filename}")
    
    # Guardar caché de vendors al finalizar
    save_vendor_cache()
    
    print("\n" + "=" * 60 + "\n")


if __name__ == "__main__":
    main()
