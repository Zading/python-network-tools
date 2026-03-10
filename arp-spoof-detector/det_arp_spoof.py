#!/usr/bin/env python3
"""
ARP Spoofing Detector PRO - Detector avanzado de ataques ARP spoofing y MITM
Detecta múltiples patrones de ataque y proporciona alertas en tiempo real
"""

from scapy.all import sniff, ARP, get_if_list, get_if_addr
from datetime import datetime
from collections import defaultdict, Counter
import threading
import time
import os
import sys
import signal
import platform

# Configuración global
STATS_INTERVAL = 5  # Segundos entre estadísticas
running = True
stop_capture = threading.Event()

# Base de datos de asignaciones IP -> MAC conocidas
tabla_arp = {}  # IP -> MAC
mac_to_ips = defaultdict(set)  # MAC -> set de IPs
ip_to_macs = defaultdict(set)  # IP -> set de MACs (para detectar duplicados)

# Estadísticas
stats = {
    "total_packets": 0,
    "arp_requests": 0,
    "arp_replies": 0,
    "gratuitous_arp": 0,
    "spoofing_detected": 0,
    "mac_changes": 0,
    "duplicate_macs": 0,
    "duplicate_ips": 0
}

# Alertas registradas
alertas = []

# Lock para thread safety
stats_lock = threading.Lock()


def play_alarm_sound():
    """Reproduce un sonido de alarma cuando se detecta una anomalía."""
    try:
        system = platform.system().lower()
        
        if system == "windows":
            try:
                import winsound
                # Tres beeps cortos y agudos
                for _ in range(3):
                    winsound.Beep(1000, 200)
                    time.sleep(0.1)
            except ImportError:
                print("\a\a\a", end="", flush=True)
        else:
            try:
                os.system("beep -f 1000 -l 200 -n -f 1000 -l 200 -n -f 1000 -l 200 2>/dev/null")
            except:
                print("\a\a\a", end="", flush=True)
    except:
        try:
            print("\a", end="", flush=True)
        except:
            pass


def signal_handler(sig, frame):
    """Maneja la señal de interrupción (Ctrl+C)."""
    global running, stop_capture
    print("\n\n⚠️  Señal de interrupción recibida. Deteniendo detector...")
    running = False
    stop_capture.set()
    threading.Timer(0.2, lambda: os._exit(0)).start()


def alerta(severidad, mensaje, detalles=None):
    """
    Muestra una alerta formateada.
    
    Args:
        severidad: "CRITICA", "ALTA", "MEDIA", "INFO"
        mensaje: Mensaje principal
        detalles: Diccionario con detalles adicionales
    """
    now = datetime.now().strftime("%H:%M:%S")
    
    # Iconos según severidad
    iconos = {
        "CRITICA": "🚨🚨🚨",
        "ALTA": "⚠️",
        "MEDIA": "⚡",
        "INFO": "ℹ️"
    }
    
    icono = iconos.get(severidad, "⚠️")
    
    # Reproducir sonido para alertas críticas y altas
    if severidad in ["CRITICA", "ALTA"]:
        play_alarm_sound()
    
    # Guardar alerta
    alerta_info = {
        "time": datetime.now(),
        "severidad": severidad,
        "mensaje": mensaje,
        "detalles": detalles or {}
    }
    alertas.append(alerta_info)
    
    # Mostrar alerta
    print("\n" + "=" * 70)
    print(f"{icono} ALERTA [{severidad}] - {now}")
    print("=" * 70)
    print(f"📋 {mensaje}")
    if detalles:
        for key, value in detalles.items():
            print(f"   {key}: {value}")
    print("=" * 70 + "\n")


def detectar_arp_spoofing(ip, mac, packet):
    """
    Detecta múltiples patrones de ARP spoofing.
    
    Returns:
        Lista de alertas detectadas
    """
    alertas_detectadas = []
    
    with stats_lock:
        # Patrón 1: Cambio de MAC para una IP conocida
        if ip in tabla_arp:
            mac_anterior = tabla_arp[ip]
            if mac_anterior != mac:
                stats["mac_changes"] += 1
                alertas_detectadas.append({
                    "severidad": "CRITICA",
                    "mensaje": f"ARP SPOOFING: Cambio de MAC detectado para {ip}",
                    "detalles": {
                        "MAC anterior": mac_anterior,
                        "MAC nueva": mac,
                        "Tipo": "Cambio de MAC"
                    }
                })
        
        # Patrón 2: Múltiples IPs para la misma MAC (posible atacante)
        if mac in mac_to_ips:
            mac_to_ips[mac].add(ip)
            if len(mac_to_ips[mac]) > 3:  # Más de 3 IPs para una MAC es sospechoso
                stats["duplicate_macs"] += 1
                alertas_detectadas.append({
                    "severidad": "ALTA",
                    "mensaje": f"MAC sospechosa: {mac} está asociada a múltiples IPs",
                    "detalles": {
                        "MAC": mac,
                        "IPs asociadas": list(mac_to_ips[mac]),
                        "Cantidad": len(mac_to_ips[mac]),
                        "Tipo": "Múltiples IPs por MAC"
                    }
                })
        else:
            mac_to_ips[mac] = {ip}
        
        # Patrón 3: Múltiples MACs para la misma IP (duplicado ARP)
        if ip in ip_to_macs:
            ip_to_macs[ip].add(mac)
            if len(ip_to_macs[ip]) > 1:  # Más de una MAC para una IP
                stats["duplicate_ips"] += 1
                alertas_detectadas.append({
                    "severidad": "CRITICA",
                    "mensaje": f"DUPLICADO ARP: Múltiples MACs responden para {ip}",
                    "detalles": {
                        "IP": ip,
                        "MACs": list(ip_to_macs[ip]),
                        "Cantidad": len(ip_to_macs[ip]),
                        "Tipo": "Duplicado ARP (MITM activo)"
                    }
                })
        else:
            ip_to_macs[ip] = {mac}
        
        # Actualizar tabla ARP
        tabla_arp[ip] = mac
    
    return alertas_detectadas


def analizar_paquete(packet):
    """Analiza paquetes ARP y detecta anomalías."""
    global stats
    
    # Verificar si debemos detener
    if stop_capture.is_set() or not running:
        return
    
    if not packet.haslayer(ARP):
        return
    
    arp = packet[ARP]
    
    with stats_lock:
        stats["total_packets"] += 1
    
    # Detectar tipo de paquete ARP
    if arp.op == 1:  # ARP Request
        with stats_lock:
            stats["arp_requests"] += 1
        
        # Detectar Gratuitous ARP (sospechoso)
        if arp.psrc == arp.pdst:  # IP origen = IP destino
            with stats_lock:
                stats["gratuitous_arp"] += 1
            
            # Gratuitous ARP puede ser legítimo o parte de un ataque
            if stats["gratuitous_arp"] > 10:  # Muchos gratuitous ARP es sospechoso
                alerta("MEDIA", 
                      f"Muchos Gratuitous ARP detectados desde {arp.psrc}",
                      {"MAC": arp.hwsrc, "Cantidad": stats["gratuitous_arp"]})
    
    elif arp.op == 2:  # ARP Reply
        with stats_lock:
            stats["arp_replies"] += 1
        
        ip = arp.psrc
        mac = arp.hwsrc
        
        # Detectar patrones de spoofing
        alertas_detectadas = detectar_arp_spoofing(ip, mac, packet)
        
        if alertas_detectadas:
            with stats_lock:
                stats["spoofing_detected"] += 1
            
            for alerta_info in alertas_detectadas:
                alerta(alerta_info["severidad"], 
                      alerta_info["mensaje"], 
                      alerta_info["detalles"])
        
        # Mostrar información del paquete (solo si es nuevo o cambió)
        if ip not in tabla_arp or tabla_arp[ip] != mac:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] ARP Reply: {ip} -> {mac}")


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
            print(f"\n📡 Paquetes ARP:")
            print(f"   Total: {stats['total_packets']}")
            print(f"   Requests: {stats['arp_requests']}")
            print(f"   Replies: {stats['arp_replies']}")
            print(f"   Gratuitous ARP: {stats['gratuitous_arp']}")
            
            print(f"\n🚨 Detecciones:")
            print(f"   Spoofing detectado: {stats['spoofing_detected']}")
            print(f"   Cambios de MAC: {stats['mac_changes']}")
            print(f"   MACs duplicadas: {stats['duplicate_macs']}")
            print(f"   IPs duplicadas: {stats['duplicate_ips']}")
            
            print(f"\n📋 Tabla ARP:")
            print(f"   Entradas registradas: {len(tabla_arp)}")
            
            if alertas:
                print(f"\n⚠️  Alertas recientes: {len(alertas)}")
                for alerta_info in alertas[-3:]:  # Últimas 3
                    print(f"   [{alerta_info['time'].strftime('%H:%M:%S')}] {alerta_info['severidad']}: {alerta_info['mensaje'][:50]}...")
            
            print("\n" + "=" * 70 + "\n")


def listar_interfaces():
    """Lista las interfaces de red disponibles."""
    try:
        interfaces = get_if_list()
        print("\n📡 Interfaces disponibles:")
        print()
        for i, iface in enumerate(interfaces, 1):
            try:
                ip = get_if_addr(iface)
                if ip and ip != "0.0.0.0":
                    print(f"  {i}. {iface:40s} [IP: {ip}]")
                else:
                    print(f"  {i}. {iface:40s} [Sin IP asignada]")
            except:
                print(f"  {i}. {iface}")
        return interfaces
    except:
        return []


def guardar_logs():
    """Guarda las alertas en un archivo de log."""
    if not alertas:
        print("⚠️  No hay alertas para guardar.")
        return
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"arp_spoofing_log_{timestamp}.txt"
    
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=" * 70 + "\n")
            f.write("  LOG DE DETECCIÓN DE ARP SPOOFING\n")
            f.write("=" * 70 + "\n")
            f.write(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total de alertas: {len(alertas)}\n\n")
            
            for alerta_info in alertas:
                f.write(f"[{alerta_info['time'].strftime('%Y-%m-%d %H:%M:%S')}] ")
                f.write(f"[{alerta_info['severidad']}] {alerta_info['mensaje']}\n")
                if alerta_info['detalles']:
                    for key, value in alerta_info['detalles'].items():
                        f.write(f"  {key}: {value}\n")
                f.write("-" * 70 + "\n")
        
        print(f"✅ Log guardado: {filename}")
    except Exception as e:
        print(f"❌ Error al guardar log: {e}")


def iniciar_detector():
    """Inicia el detector de ARP spoofing."""
    global running, stop_capture
    
    # Configurar manejador de señales
    signal.signal(signal.SIGINT, signal_handler)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, signal_handler)
    
    # Resetear flags
    running = True
    stop_capture.clear()
    
    print("\n" + "=" * 70)
    print("  🛡️  ARP SPOOFING DETECTOR PRO")
    print("=" * 70)
    print("\nDetecta múltiples patrones de ataque ARP spoofing:")
    print("  • Cambio de MAC para IPs conocidas")
    print("  • Múltiples IPs para una misma MAC")
    print("  • Múltiples MACs para una misma IP (duplicado ARP)")
    print("  • Gratuitous ARP sospechoso")
    print()
    
    # Seleccionar interfaz
    interfaces = listar_interfaces()
    iface = None
    if interfaces:
        try:
            iface_choice = input(f"Selecciona interfaz (1-{len(interfaces)}, Enter para default): ").strip()
            if iface_choice and iface_choice.isdigit():
                iface = interfaces[int(iface_choice) - 1]
                print(f"✓ Usando interfaz: {iface}")
            else:
                print("✓ Usando interfaz por defecto")
        except:
            pass
    
    print("\n" + "=" * 70)
    print("🚀 Iniciando detección... (CTRL+C para detener)")
    print("=" * 70 + "\n")
    
    # Iniciar thread de estadísticas
    stats_thread = threading.Thread(target=mostrar_estadisticas, daemon=True)
    stats_thread.start()
    
    try:
        # Función stop_filter
        def should_stop(packet):
            return stop_capture.is_set() or not running
        
        # Thread de verificación periódica
        def periodic_check():
            while running and not stop_capture.is_set():
                time.sleep(0.1)
        
        check_thread = threading.Thread(target=periodic_check, daemon=True)
        check_thread.start()
        
        # Iniciar captura
        sniff(
            filter="arp",
            prn=analizar_paquete,
            store=False,
            iface=iface,
            stop_filter=should_stop
        )
        
    except KeyboardInterrupt:
        running = False
        stop_capture.set()
        print("\n\n⚠️  Detección detenida por el usuario (Ctrl+C).")
    except Exception as e:
        running = False
        stop_capture.set()
        print(f"\n❌ Error durante la detección: {e}")
        import traceback
        traceback.print_exc()
    finally:
        running = False
        stop_capture.set()
        time.sleep(0.5)


if __name__ == "__main__":
    try:
        iniciar_detector()
        
        # Opciones post-detección
        print("\n" + "=" * 70)
        print("  📋 OPCIONES POST-DETECCIÓN")
        print("=" * 70)
        
        if alertas:
            print(f"\n⚠️  Total de alertas detectadas: {len(alertas)}")
            guardar = input("\n¿Guardar log de alertas? (s/n): ").strip().lower()
            if guardar in ['s', 'si', 'sí', 'y', 'yes']:
                guardar_logs()
        else:
            print("\n✅ No se detectaron anomalías durante la sesión.")
        
        print("\n✅ Detector finalizado.\n")
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Programa interrumpido por el usuario.")
        running = False
        stop_capture.set()
        if alertas:
            guardar_logs()
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
