#!/usr/bin/env python3
"""
Network Sniffer PRO - Analizador de tráfico de red avanzado
Optimizado para eficiencia y análisis profundo
"""

from scapy.all import sniff, wrpcap, IP, TCP, UDP, ARP, ICMP, DNS, Raw
from datetime import datetime
from collections import Counter, defaultdict, deque
import threading
import time
import os
import sys
import signal
import json
import pickle
import numpy as np

# Machine Learning para detección de anomalías
try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    # Fallback para numpy si no está disponible
    try:
        import numpy as np
    except ImportError:
        np = None
    print("⚠️  scikit-learn no está instalado. ML deshabilitado.")
    print("   Instala con: pip install scikit-learn numpy")

# Configuración global
MAX_PACKETS_IN_MEMORY = 10000  # Límite de paquetes en memoria
STATS_INTERVAL = 5  # Segundos entre estadísticas
BUFFER_SIZE = 1000  # Tamaño del buffer circular

# Contadores y estadísticas
protocounter = Counter()
packet_buffer = deque(maxlen=BUFFER_SIZE)  # Buffer circular
captured_packets = deque(maxlen=MAX_PACKETS_IN_MEMORY)  # Buffer circular para guardar
stats_lock = threading.Lock()
running = True
stop_capture = threading.Event()  # Event para detener captura

# Estadísticas avanzadas
connection_stats = defaultdict(lambda: {"packets": 0, "bytes": 0, "first_seen": None, "last_seen": None})
port_stats = Counter()
ip_stats = Counter()
anomalies = []

# Machine Learning para detección de anomalías
ml_model = None
ml_scaler = None
ml_features_history = deque(maxlen=1000)  # Historial de features para entrenamiento
ml_enabled = False
ml_anomaly_threshold = 0.3  # Umbral de confianza para anomalías ML


# ==================== MACHINE LEARNING PARA DETECCIÓN DE ANOMALÍAS ====================

def extract_ml_features(packet, src_ip, dst_ip, packet_size, timestamp):
    """
    Extrae características (features) de un paquete para ML.
    Retorna un vector de características normalizado.
    """
    features = {
        'packet_size': float(packet_size),
        'protocol_tcp': 1.0 if packet.haslayer(TCP) else 0.0,
        'protocol_udp': 1.0 if packet.haslayer(UDP) else 0.0,
        'protocol_icmp': 1.0 if packet.haslayer(ICMP) else 0.0,
        'protocol_arp': 1.0 if packet.haslayer(ARP) else 0.0,
        'has_raw': 1.0 if packet.haslayer(Raw) else 0.0,
        'tcp_syn': 0.0,
        'tcp_ack': 0.0,
        'tcp_rst': 0.0,
        'tcp_fin': 0.0,
        'tcp_urg': 0.0,
        'tcp_psh': 0.0,
        'src_port': 0.0,
        'dst_port': 0.0,
        'icmp_type': 0.0,
        'ip_ttl': 0.0,
        'ip_fragmented': 0.0,
        'hour': float(timestamp.hour),
        'minute': float(timestamp.minute),
    }
    
    # Características TCP
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        features['tcp_syn'] = 1.0 if tcp.flags & 0x02 else 0.0
        features['tcp_ack'] = 1.0 if tcp.flags & 0x10 else 0.0
        features['tcp_rst'] = 1.0 if tcp.flags & 0x04 else 0.0
        features['tcp_fin'] = 1.0 if tcp.flags & 0x01 else 0.0
        features['tcp_urg'] = 1.0 if tcp.flags & 0x20 else 0.0
        features['tcp_psh'] = 1.0 if tcp.flags & 0x08 else 0.0
        features['src_port'] = float(tcp.sport)
        features['dst_port'] = float(tcp.dport)
    
    # Características UDP
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        features['src_port'] = float(udp.sport)
        features['dst_port'] = float(udp.dport)
    
    # Características ICMP
    if packet.haslayer(ICMP):
        icmp = packet[ICMP]
        features['icmp_type'] = float(icmp.type)
    
    # Características IP
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        features['ip_ttl'] = float(ip_layer.ttl)
        features['ip_fragmented'] = 1.0 if (ip_layer.flags & 0x1 or ip_layer.frag > 0) else 0.0
    
    # Estadísticas contextuales (últimos 100 paquetes)
    with stats_lock:
        # Frecuencia de paquetes desde src_ip
        src_freq = sum(1 for p in list(packet_buffer)[-100:] if p.get('src') == src_ip)
        features['src_frequency'] = float(src_freq)
        
        # Frecuencia de paquetes hacia dst_ip
        dst_freq = sum(1 for p in list(packet_buffer)[-100:] if p.get('dst') == dst_ip)
        features['dst_frequency'] = float(dst_freq)
        
        # Tamaño promedio de paquetes recientes
        recent_sizes = [p.get('size', 0) for p in list(packet_buffer)[-50:]]
        if recent_sizes and np is not None:
            features['avg_packet_size'] = float(np.mean(recent_sizes))
        else:
            features['avg_packet_size'] = float(sum(recent_sizes) / len(recent_sizes)) if recent_sizes else 0.0
    
    # Convertir a array numpy
    feature_order = [
        'packet_size', 'protocol_tcp', 'protocol_udp', 'protocol_icmp', 'protocol_arp',
        'has_raw', 'tcp_syn', 'tcp_ack', 'tcp_rst', 'tcp_fin', 'tcp_urg', 'tcp_psh',
        'src_port', 'dst_port', 'icmp_type', 'ip_ttl', 'ip_fragmented',
        'hour', 'minute', 'src_frequency', 'dst_frequency', 'avg_packet_size'
    ]
    
    feature_array = [features.get(key, 0.0) for key in feature_order]
    
    if np is not None:
        return np.array(feature_array)
    else:
        # Fallback si numpy no está disponible
        return feature_array


def train_ml_model():
    """
    Entrena el modelo de ML con el historial de features.
    Usa Isolation Forest para detección de anomalías sin supervisión.
    """
    global ml_model, ml_scaler
    
    if not ML_AVAILABLE:
        return False
    
    if len(ml_features_history) < 50:  # Necesitamos al menos 50 muestras
        return False
    
    if np is None:
        return False
    
    try:
        # Convertir historial a array numpy
        X = np.array(list(ml_features_history))
        
        # Normalizar features
        ml_scaler = StandardScaler()
        X_scaled = ml_scaler.fit_transform(X)
        
        # Entrenar Isolation Forest
        # contamination: proporción esperada de anomalías (ajustable)
        ml_model = IsolationForest(
            n_estimators=100,
            contamination=0.1,  # Esperamos ~10% de anomalías
            random_state=42,
            n_jobs=-1
        )
        ml_model.fit(X_scaled)
        
        return True
    except Exception as e:
        print(f"⚠️  Error entrenando modelo ML: {e}")
        return False


def detect_ml_anomaly(features):
    """
    Detecta si un paquete es anómalo usando ML.
    Retorna (is_anomaly, anomaly_score)
    """
    global ml_model, ml_scaler
    
    if not ML_AVAILABLE or ml_model is None or ml_scaler is None:
        return False, 0.0
    
    try:
        # Normalizar features
        features_scaled = ml_scaler.transform(features.reshape(1, -1))
        
        # Predecir
        prediction = ml_model.predict(features_scaled)[0]  # -1 = anomalía, 1 = normal
        anomaly_score = ml_model.score_samples(features_scaled)[0]  # Score más negativo = más anómalo
        
        is_anomaly = prediction == -1
        # Normalizar score a [0, 1] donde 1 es más anómalo
        normalized_score = max(0.0, min(1.0, (anomaly_score + 0.5) * -1))
        
        return is_anomaly, normalized_score
    except Exception as e:
        return False, 0.0


def save_ml_model(filename="ml_model.pkl"):
    """Guarda el modelo ML entrenado."""
    global ml_model, ml_scaler
    
    if ml_model is None or ml_scaler is None:
        return False
    
    try:
        with open(filename, 'wb') as f:
            pickle.dump({
                'model': ml_model,
                'scaler': ml_scaler
            }, f)
        return True
    except Exception as e:
        print(f"⚠️  Error guardando modelo ML: {e}")
        return False


def load_ml_model(filename="ml_model.pkl"):
    """Carga un modelo ML previamente entrenado."""
    global ml_model, ml_scaler
    
    if not ML_AVAILABLE:
        return False
    
    if not os.path.exists(filename):
        return False
    
    try:
        with open(filename, 'rb') as f:
            data = pickle.load(f)
            ml_model = data['model']
            ml_scaler = data['scaler']
        return True
    except Exception as e:
        print(f"⚠️  Error cargando modelo ML: {e}")
        return False


def signal_handler(sig, frame):
    """Maneja la señal de interrupción (Ctrl+C) de forma robusta."""
    global running, stop_capture
    print("\n\n⚠️  Señal de interrupción recibida. Deteniendo captura...")
    running = False
    stop_capture.set()
    # Forzar salida después de un breve delay
    threading.Timer(0.5, force_exit).start()


def force_exit():
    """Fuerza la salida del programa si es necesario."""
    os._exit(0)


def get_packet_size(packet):
    """Obtiene el tamaño del paquete en bytes."""
    try:
        return len(packet)
    except:
        return 0


def analyze_tcp_flags(tcp_layer):
    """Analiza flags TCP para detectar patrones."""
    flags = []
    if tcp_layer.flags & 0x01: flags.append("FIN")
    if tcp_layer.flags & 0x02: flags.append("SYN")
    if tcp_layer.flags & 0x04: flags.append("RST")
    if tcp_layer.flags & 0x08: flags.append("PSH")
    if tcp_layer.flags & 0x10: flags.append("ACK")
    if tcp_layer.flags & 0x20: flags.append("URG")
    return ", ".join(flags) if flags else "None"


def detect_anomalies(packet, src_ip, dst_ip, proto_type):
    """Detecta anomalías y patrones sospechosos."""
    anomalies_found = []
    
    # Detectar escaneo de puertos (múltiples puertos desde una IP)
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        if tcp.flags & 0x02:  # SYN
            with stats_lock:
                port_stats[(src_ip, dst_ip, tcp.dport)] += 1
                # Contar puertos únicos escaneados desde una IP
                ports_from_src = sum(1 for k in port_stats.keys() if k[0] == src_ip and k[1] == dst_ip)
                if ports_from_src > 20:  # Más de 20 puertos diferentes
                    anomalies_found.append(f"🚨 PORT SCAN: {src_ip} escaneando {dst_ip} ({ports_from_src} puertos)")
                
                # Detectar conexiones TCP sospechosas (muchos RST)
                if tcp.flags & 0x04:  # RST
                    rst_key = f"{src_ip}_RST"
                    ip_stats[rst_key] += 1
                    if ip_stats[rst_key] > 50:
                        anomalies_found.append(f"⚠️  Múltiples RST desde {src_ip} (posible firewall o host inalcanzable)")
    
    # Detectar ICMP flood (ping flood)
    if packet.haslayer(ICMP):
        icmp = packet[ICMP]
        if icmp.type == 8:  # Echo request
            with stats_lock:
                icmp_key = f"{src_ip}_ICMP"
                ip_stats[icmp_key] += 1
                if ip_stats[icmp_key] > 100:  # Más de 100 pings
                    anomalies_found.append(f"🚨 ICMP FLOOD: {src_ip} enviando exceso de pings ({ip_stats[icmp_key]} paquetes)")
        
        # Detectar ICMP redirects (posible ataque)
        elif icmp.type == 5:
            anomalies_found.append(f"⚠️  ICMP Redirect detectado: {src_ip} -> {dst_ip} (posible ataque)")
        
        # Detectar ICMP unreachable masivos
        elif icmp.type == 3:
            with stats_lock:
                unreach_key = f"{src_ip}_UNREACH"
                ip_stats[unreach_key] += 1
                if ip_stats[unreach_key] > 20:
                    anomalies_found.append(f"⚠️  Múltiples ICMP Unreachable desde {src_ip}")
    
    # Detectar tráfico UDP sospechoso (posible scan)
    if packet.haslayer(UDP):
        udp = packet[UDP]
        with stats_lock:
            udp_key = f"{src_ip}_UDP_{dst_ip}"
            ip_stats[udp_key] += 1
            if ip_stats[udp_key] > 50:  # Muchos paquetes UDP
                anomalies_found.append(f"⚠️  Tráfico UDP inusual: {src_ip} -> {dst_ip} ({ip_stats[udp_key]} paquetes)")
    
    # Detectar conexiones a puertos sospechosos
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        suspicious_ports = [4444, 5555, 6666, 31337, 12345, 54321]  # Puertos comunes de backdoors
        if tcp.dport in suspicious_ports and tcp.flags & 0x02:  # SYN a puerto sospechoso
            anomalies_found.append(f"🚨 CONEXIÓN SOSPECHOSA: {src_ip} -> {dst_ip}:{tcp.dport} (puerto común de backdoor)")
    
    # Detectar tráfico desde IPs privadas a externas (posible NAT bypass)
    try:
        from ipaddress import ip_address, AddressValueError
        try:
            src_ip_obj = ip_address(src_ip)
            dst_ip_obj = ip_address(dst_ip)
            if src_ip_obj.is_private and not dst_ip_obj.is_private:
                # Esto es normal, pero podemos rastrearlo
                pass
        except (ValueError, AddressValueError):
            pass
    except:
        pass
    
    # Detectar paquetes fragmentados (posible evasión)
    if packet.getlayer(IP):
        ip_layer = packet[IP]
        if ip_layer.flags & 0x1 or ip_layer.frag > 0:  # Fragmentado
            with stats_lock:
                frag_key = f"{src_ip}_FRAG"
                ip_stats[frag_key] += 1
                if ip_stats[frag_key] > 10:
                    anomalies_found.append(f"⚠️  Múltiples paquetes fragmentados desde {src_ip} (posible evasión)")
    
    # Detectar conexiones a múltiples IPs desde una sola IP (posible botnet)
    with stats_lock:
        unique_dsts_key = f"{src_ip}_unique_dsts"
        if unique_dsts_key not in ip_stats:
            ip_stats[unique_dsts_key] = set()
        if isinstance(ip_stats[unique_dsts_key], set):
            ip_stats[unique_dsts_key].add(dst_ip)
            if len(ip_stats[unique_dsts_key]) > 50:  # Más de 50 destinos diferentes
                anomalies_found.append(f"🚨 BOTNET CANDIDATO: {src_ip} conectando a {len(ip_stats[unique_dsts_key])} destinos diferentes")
    
    return anomalies_found


def extract_http_info(packet):
    """Extrae información HTTP del paquete."""
    http_info = {}
    
    try:
        # Análisis básico de HTTP desde Raw layer
        if packet.haslayer(Raw):
            raw = packet[Raw].load
            try:
                http_str = raw.decode('utf-8', errors='ignore')
                if http_str.startswith('HTTP/'):
                    # Es una respuesta HTTP
                    first_line = http_str.split('\n')[0]
                    http_info["type"] = "Response"
                    http_info["status_line"] = first_line.strip()
                elif any(method in http_str for method in ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS']):
                    # Es una petición HTTP
                    lines = http_str.split('\n')
                    if lines:
                        request_line = lines[0].strip()
                        http_info["type"] = "Request"
                        http_info["request_line"] = request_line
                        # Intentar extraer host
                        for line in lines[1:10]:
                            if line.lower().startswith('host:'):
                                http_info["host"] = line.split(':', 1)[1].strip()
                                break
            except:
                pass
    except:
        pass
    
    return http_info


def extract_dns_info(packet):
    """Extrae información DNS del paquete."""
    dns_info = {}
    
    try:
        if packet.haslayer(DNS):
            dns = packet[DNS]
            dns_info["qr"] = "Query" if dns.qr == 0 else "Response"
            if dns.qr == 0:  # Query
                if hasattr(dns, 'qd') and dns.qd:
                    dns_info["query"] = dns.qd.qname.decode().rstrip('.') if hasattr(dns.qd, 'qname') else "Unknown"
            else:  # Response
                if hasattr(dns, 'an') and dns.an:
                    try:
                        dns_info["answers"] = [str(dns.an.rdata) for _ in range(min(dns.ancount, 5)) if dns.an]
                    except:
                        dns_info["answers"] = []
    except:
        pass
    
    return dns_info


def analizar_paquete(packet):
    """Parsea y analiza paquetes de forma eficiente."""
    global protocounter, connection_stats
    
    # Verificar si debemos detener
    if stop_capture.is_set() or not running:
        return
    
    packet_size = get_packet_size(packet)
    timestamp = datetime.now()
    
    # Análisis de capa IP
    capa_ip = packet.getlayer(IP)
    
    if capa_ip:
        src = capa_ip.src
        dst = capa_ip.dst
        proto = capa_ip.proto
        
        # Actualizar estadísticas de conexión
        conn_key = f"{src}->{dst}"
        with stats_lock:
            connection_stats[conn_key]["packets"] += 1
            connection_stats[conn_key]["bytes"] += packet_size
            if not connection_stats[conn_key]["first_seen"]:
                connection_stats[conn_key]["first_seen"] = timestamp
            connection_stats[conn_key]["last_seen"] = timestamp
        
        # Análisis por protocolo
        tipo = ""
        info_extra = ""
        
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            dport = tcp.dport
            sport = tcp.sport
            flags = analyze_tcp_flags(tcp)
            tipo = f"TCP {sport}->{dport}"
            info_extra = f"Flags: {flags}"
            
            # Análisis HTTP
            http_info = extract_http_info(packet)
            if http_info:
                if http_info.get("type") == "Request":
                    info_extra = f"HTTP {http_info.get('request_line', 'Request')[:60]}"
                else:
                    info_extra = f"HTTP {http_info.get('status_line', 'Response')[:60]}"
            
            protocounter["TCP"] += 1
            
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            dport = udp.dport
            sport = udp.sport
            tipo = f"UDP {sport}->{dport}"
            
            # Análisis DNS
            dns_info = extract_dns_info(packet)
            if dns_info:
                if dns_info.get("qr") == "Query":
                    info_extra = f"DNS Query: {dns_info.get('query', 'Unknown')}"
                else:
                    info_extra = f"DNS Response: {dns_info.get('answers', [])}"
            
            protocounter["UDP"] += 1
            
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            tipo = f"ICMP type {icmp.type}"
            if icmp.type == 8:
                info_extra = "Echo Request"
            elif icmp.type == 0:
                info_extra = "Echo Reply"
            elif icmp.type == 3:
                info_extra = "Destination Unreachable"
            elif icmp.type == 11:
                info_extra = "Time Exceeded"
            protocounter["ICMP"] += 1
            
        else:
            tipo = f"IP proto {proto}"
            protocounter["OTROS"] += 1
        
        # Detectar anomalías (método basado en reglas)
        anomalies_found = detect_anomalies(packet, src, dst, tipo)
        if anomalies_found:
            for anomaly in anomalies_found:
                anomalies.append({
                    "time": timestamp,
                    "anomaly": anomaly,
                    "src": src,
                    "dst": dst,
                    "type": "rule_based"
                })
                # Mostrar alerta de forma más visible
                print("\n" + "=" * 70)
                print(f"🚨🚨🚨 ALERTA DE SEGURIDAD (Reglas) 🚨🚨🚨")
                print("=" * 70)
                print(f"⏰ Hora: {timestamp.strftime('%H:%M:%S')}")
                print(f"📋 {anomaly}")
                print(f"📍 Origen: {src} -> Destino: {dst}")
                print("=" * 70 + "\n")
        
        # Detección de anomalías con Machine Learning
        if ml_enabled and ML_AVAILABLE:
            try:
                # Extraer features
                features = extract_ml_features(packet, src, dst, packet_size, timestamp)
                
                # Agregar al historial para entrenamiento futuro
                ml_features_history.append(features)
                
                # Detectar anomalía
                is_anomaly, anomaly_score = detect_ml_anomaly(features)
                
                if is_anomaly and anomaly_score >= ml_anomaly_threshold:
                    ml_anomaly_msg = f"🤖 ML ANOMALY DETECTED: Score {anomaly_score:.2f} (Threshold: {ml_anomaly_threshold})"
                    anomalies.append({
                        "time": timestamp,
                        "anomaly": ml_anomaly_msg,
                        "src": src,
                        "dst": dst,
                        "type": "ml_based",
                        "score": anomaly_score
                    })
                    # Mostrar alerta ML
                    print("\n" + "=" * 70)
                    print(f"🤖🤖🤖 ALERTA ML - ANOMALÍA DETECTADA 🤖🤖🤖")
                    print("=" * 70)
                    print(f"⏰ Hora: {timestamp.strftime('%H:%M:%S')}")
                    print(f"📋 {ml_anomaly_msg}")
                    print(f"📍 Origen: {src} -> Destino: {dst}")
                    print(f"📊 Score de anomalía: {anomaly_score:.3f}")
                    print(f"🔍 Tipo: {tipo}")
                    print("=" * 70 + "\n")
                
                # Re-entrenar modelo periódicamente (cada 500 paquetes)
                if len(ml_features_history) % 500 == 0 and len(ml_features_history) >= 50:
                    if train_ml_model():
                        print(f"✅ Modelo ML re-entrenado con {len(ml_features_history)} muestras")
            except Exception as e:
                # Silenciar errores de ML para no interrumpir captura
                pass
        
        # Mostrar información del paquete
        output = f"[{timestamp.strftime('%H:%M:%S')}] {src} -> {dst} | {tipo}"
        if info_extra:
            output += f" | {info_extra}"
        print(output)
        
        # Guardar en buffer circular
        packet_buffer.append({
            "time": timestamp,
            "src": src,
            "dst": dst,
            "type": tipo,
            "size": packet_size,
            "packet": packet
        })
        
        # Guardar paquete completo (con límite de memoria)
        captured_packets.append(packet)
    
    elif packet.haslayer(ARP):
        arp = packet[ARP]
        src = arp.psrc
        dst = arp.pdst
        print(f"[{datetime.now().strftime('%H:%M:%S')}] [ARP] {src} pregunta por {dst}")
        protocounter["ARP"] += 1
        
        packet_buffer.append({
            "time": datetime.now(),
            "src": src,
            "dst": dst,
            "type": "ARP",
            "size": packet_size,
            "packet": packet
        })
        captured_packets.append(packet)


def mostrar_estadisticas():
    """Muestra estadísticas en tiempo real."""
    global running
    
    while running and not stop_capture.is_set():
        time.sleep(STATS_INTERVAL)
        
        if stop_capture.is_set():
            break
        
        with stats_lock:
            print("\n" + "=" * 70)
            print("  📊 ESTADÍSTICAS EN TIEMPO REAL")
            print("=" * 70)
            
            # Estadísticas de protocolos
            print("\n📡 Protocolos:")
            total_packets = sum(protocounter.values())
            for proto, count in protocounter.most_common():
                percentage = (count / total_packets * 100) if total_packets > 0 else 0
                print(f"  {proto:10s}: {count:6d} ({percentage:5.1f}%)")
            
            # Top conexiones
            if connection_stats:
                print("\n🔗 Top 5 Conexiones:")
                sorted_conns = sorted(connection_stats.items(), 
                                     key=lambda x: x[1]["packets"], reverse=True)[:5]
                for conn, stats in sorted_conns:
                    duration = (stats["last_seen"] - stats["first_seen"]).total_seconds() if stats["first_seen"] else 0
                    print(f"  {conn:30s}: {stats['packets']:5d} pkts, {stats['bytes']:8d} bytes, {duration:.1f}s")
            
            # Top IPs
            if connection_stats:
                print("\n🌐 Top 5 IPs por tráfico:")
                ip_traffic = defaultdict(int)
                for conn, stats in connection_stats.items():
                    src, dst = conn.split("->")
                    ip_traffic[src] += stats["bytes"]
                    ip_traffic[dst] += stats["bytes"]
                
                for ip, bytes_count in sorted(ip_traffic.items(), key=lambda x: x[1], reverse=True)[:5]:
                    print(f"  {ip:20s}: {bytes_count:10d} bytes ({bytes_count/1024/1024:.2f} MB)")
            
            # Anomalías recientes
            if anomalies:
                print(f"\n⚠️  Anomalías detectadas: {len(anomalies)}")
                for anomaly in anomalies[-3:]:  # Últimas 3
                    print(f"  [{anomaly['time'].strftime('%H:%M:%S')}] {anomaly['anomaly']}")
            
            print("\n" + "=" * 70 + "\n")


def guardar_pcap(filename=None):
    """Guarda la captura en formato PCAP."""
    if not filename:
        filename = f"captura_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
    
    if captured_packets:
        wrpcap(filename, list(captured_packets))
        print(f"✅ Captura guardada: {filename} ({len(captured_packets)} paquetes)")
        return filename
    else:
        print("❌ No hay paquetes para guardar")
        return None


def export_stats(filename=None):
    """Exporta estadísticas a archivo de texto."""
    if not filename:
        filename = f"estadisticas_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("  ESTADÍSTICAS DE CAPTURA\n")
        f.write("=" * 70 + "\n\n")
        f.write(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total de paquetes: {sum(protocounter.values())}\n\n")
        
        f.write("Protocolos:\n")
        for proto, count in protocounter.most_common():
            f.write(f"  {proto}: {count}\n")
        
        f.write("\nTop Conexiones:\n")
        sorted_conns = sorted(connection_stats.items(), 
                             key=lambda x: x[1]["packets"], reverse=True)[:10]
        for conn, stats in sorted_conns:
            f.write(f"  {conn}: {stats['packets']} pkts, {stats['bytes']} bytes\n")
        
        if anomalies:
            f.write("\nAnomalías detectadas:\n")
            for anomaly in anomalies:
                f.write(f"  [{anomaly['time']}] {anomaly['anomaly']}\n")
    
    print(f"✅ Estadísticas guardadas: {filename}")


def listar_interfaces():
    """Lista las interfaces de red disponibles con información."""
    try:
        from scapy.all import get_if_list, get_if_addr
        interfaces = get_if_list()
        print("\n📡 Interfaces disponibles:")
        print("   (En Windows, cada adaptador virtual aparece como una interfaz)")
        print()
        for i, iface in enumerate(interfaces, 1):
            try:
                # Intentar obtener la IP de la interfaz
                ip = get_if_addr(iface)
                if ip and ip != "0.0.0.0":
                    print(f"  {i}. {iface:40s} [IP: {ip}]")
                else:
                    print(f"  {i}. {iface:40s} [Sin IP asignada]")
            except:
                print(f"  {i}. {iface}")
        print("\n💡 Tip: En Windows, las interfaces con nombres 'NPF_' son adaptadores de red.")
        print("   La interfaz 'NPF_Loopback' es el adaptador de loopback (localhost).")
        return interfaces
    except:
        return []


def iniciar_sniffer():
    """Inicia el sniffer con configuración avanzada."""
    global running, stop_capture
    
    # Configurar manejador de señales para Ctrl+C
    signal.signal(signal.SIGINT, signal_handler)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, signal_handler)
    
    # Resetear flags
    running = True
    stop_capture.clear()
    
    print("\n" + "=" * 70)
    print("  🔍 NETWORK SNIFFER PRO")
    print("=" * 70)
    
    # Seleccionar interfaz
    interfaces = listar_interfaces()
    iface = None
    if interfaces:
        try:
            iface_choice = input(f"\nSelecciona interfaz (1-{len(interfaces)}, Enter para default): ").strip()
            if iface_choice and iface_choice.isdigit():
                iface = interfaces[int(iface_choice) - 1]
                print(f"✓ Usando interfaz: {iface}")
            else:
                print("✓ Usando interfaz por defecto")
        except:
            pass
    
    # Filtro BPF
    print("\nFiltros BPF comunes:")
    print("  1. Sin filtro (todos los paquetes)")
    print("  2. Solo TCP")
    print("  3. Solo UDP")
    print("  4. Solo ICMP")
    print("  5. Solo HTTP (puerto 80)")
    print("  6. Solo DNS (puerto 53)")
    print("  7. Personalizado")
    
    filtro_choice = input("\nSelecciona filtro (1-7): ").strip()
    
    filtros = {
        "1": "",
        "2": "tcp",
        "3": "udp",
        "4": "icmp",
        "5": "tcp port 80",
        "6": "udp port 53",
        "7": None
    }
    
    if filtro_choice == "7":
        filtro = input("Ingresa filtro BPF personalizado: ").strip()
    else:
        filtro = filtros.get(filtro_choice, "")
    
    if filtro:
        print(f"✓ Filtro aplicado: {filtro}")
    else:
        print("✓ Sin filtro (capturando todo)")
    
    # Límite de paquetes
    try:
        limit_input = input("\nLímite de paquetes (Enter para ilimitado): ").strip()
        limit = int(limit_input) if limit_input else 0
    except:
        limit = 0
    
    # Habilitar Machine Learning
    global ml_enabled
    if ML_AVAILABLE:
        ml_choice = input("\n¿Habilitar detección de anomalías con Machine Learning? (s/n): ").strip().lower()
        ml_enabled = ml_choice in ['s', 'si', 'sí', 'y', 'yes']
        
        if ml_enabled:
            # Intentar cargar modelo pre-entrenado
            if load_ml_model():
                print("✅ Modelo ML cargado desde archivo")
            else:
                print("ℹ️  Modelo ML se entrenará automáticamente durante la captura")
                print("   (Se necesitan al menos 50 paquetes para entrenar)")
    else:
        ml_enabled = False
        print("\n⚠️  ML deshabilitado (scikit-learn no disponible)")
    
    print("\n" + "=" * 70)
    print("🚀 Iniciando captura... (CTRL+C para detener)")
    if ml_enabled:
        print("🤖 Machine Learning: ACTIVADO")
    print("=" * 70 + "\n")
    
    # Iniciar thread de estadísticas
    stats_thread = threading.Thread(target=mostrar_estadisticas, daemon=True)
    stats_thread.start()
    
    try:
        # Función stop_filter que verifica el flag periódicamente
        def should_stop(packet):
            """Verifica si debemos detener la captura."""
            return stop_capture.is_set() or not running
        
        # Iniciar captura con stop_filter para poder interrumpir
        sniff(
            filter=filtro if filtro else None,
            prn=analizar_paquete,
            store=False,  # No almacenar en memoria de scapy
            iface=iface,
            count=limit if limit > 0 else 0,
            stop_filter=should_stop  # Permite interrumpir la captura
        )
        
    except KeyboardInterrupt:
        running = False
        stop_capture.set()
        print("\n\n⚠️  Captura detenida por el usuario (Ctrl+C).")
    except Exception as e:
        running = False
        stop_capture.set()
        print(f"\n❌ Error durante la captura: {e}")
        import traceback
        traceback.print_exc()
    finally:
        running = False
        stop_capture.set()
        time.sleep(0.5)  # Dar tiempo a que termine el thread de estadísticas


if __name__ == "__main__":
    try:
        iniciar_sniffer()
        
        # Opciones post-captura
        print("\n" + "=" * 70)
        print("  📋 OPCIONES POST-CAPTURA")
        print("=" * 70)
        
        guardar = input("\n¿Guardar captura en PCAP? (s/n): ").strip().lower()
        if guardar in ['s', 'si', 'sí', 'y', 'yes']:
            guardar_pcap()
        
        exportar = input("\n¿Exportar estadísticas? (s/n): ").strip().lower()
        if exportar in ['s', 'si', 'sí', 'y', 'yes']:
            export_stats()
        
        # Guardar modelo ML si está entrenado
        if ml_enabled and ml_model is not None:
            guardar_ml = input("\n¿Guardar modelo ML entrenado? (s/n): ").strip().lower()
            if guardar_ml in ['s', 'si', 'sí', 'y', 'yes']:
                if save_ml_model():
                    print("✅ Modelo ML guardado en ml_model.pkl")
                else:
                    print("❌ Error guardando modelo ML")
        
        print("\n✅ Sniffer finalizado.\n")
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Programa interrumpido por el usuario.")
        running = False
        stop_capture.set()
        guardar_pcap()
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
