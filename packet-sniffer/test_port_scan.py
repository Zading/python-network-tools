#!/usr/bin/env python3
"""
Script de prueba para simular escaneo de puertos
Úsalo para verificar que el sniffer detecta correctamente los port scans
"""

import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

def get_local_ip():
    """Obtiene la IP local de la interfaz de red activa."""
    try:
        # Conectar a un servidor externo para obtener la IP local
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.1)
        # No necesita realmente conectar, solo obtiene la IP de la interfaz
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except:
        try:
            # Fallback: usar hostname
            return socket.gethostbyname(socket.gethostname())
        except:
            return None

def scan_port(host, port, timeout=0.5):
    """Intenta conectar a un puerto."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return port, result == 0
    except Exception as e:
        return port, False

def port_scan_test(host, num_ports=30, start_port=1, local_ip=None):
    """
    Realiza un escaneo de puertos para pruebas.
    
    Args:
        host: IP o hostname a escanear
        num_ports: Número de puertos a escanear (default: 30 para activar detección)
        start_port: Puerto inicial (default: 1)
        local_ip: IP local detectada (para mostrar advertencias)
    """
    print("=" * 70)
    print("  SIMULADOR DE PORT SCAN - PRUEBA DE DETECCIÓN")
    print("=" * 70)
    print(f"\n🎯 Objetivo: {host}")
    print(f"📊 Puertos a escanear: {num_ports} (desde puerto {start_port})")
    print(f"⏱️  Iniciando escaneo en 3 segundos...")
    print("\n💡 IMPORTANTE: Asegúrate de tener el sniffer corriendo en otra terminal")
    print("   El sniffer debería detectar este escaneo como anomalía.")
    
    if host.lower() in ["localhost", "127.0.0.1"]:
        print("\n⚠️  ADVERTENCIA: Escaneando 'localhost' puede no ser detectado")
        print("   porque el tráfico loopback no pasa por la interfaz física.")
        if local_ip:
            print(f"   💡 Para mejor detección, escanea '{local_ip}' o otra IP en tu red.")
    print()
    
    time.sleep(3)
    
    ports_to_scan = list(range(start_port, start_port + num_ports))
    open_ports = []
    closed_ports = []
    
    print(f"🚀 Escaneando {num_ports} puertos...\n")
    start_time = time.time()
    
    # Escaneo con threads para mayor velocidad
    with ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(scan_port, host, port): port for port in ports_to_scan}
        
        for future in as_completed(futures):
            port, is_open = future.result()
            if is_open:
                open_ports.append(port)
                print(f"  ✓ Puerto {port:5d} - ABIERTO")
            else:
                closed_ports.append(port)
                print(f"  ✗ Puerto {port:5d} - Cerrado/Filtrado", end='\r')
    
    elapsed_time = time.time() - start_time
    
    print("\n" + "=" * 70)
    print("  RESULTADOS DEL ESCANEO")
    print("=" * 70)
    print(f"\n✅ Puertos abiertos: {len(open_ports)}")
    if open_ports:
        print(f"   {sorted(open_ports)}")
    print(f"\n❌ Puertos cerrados/filtrados: {len(closed_ports)}")
    print(f"\n⏱️  Tiempo total: {elapsed_time:.2f} segundos")
    print(f"📊 Velocidad: {num_ports/elapsed_time:.1f} puertos/segundo")
    
    print("\n" + "=" * 70)
    print("  VERIFICACIÓN")
    print("=" * 70)
    print("\n🔍 Revisa la terminal del sniffer:")
    print("   - Deberías ver una alerta: '🚨 PORT SCAN: [tu IP] escaneando [host]'")
    print("   - El número de puertos detectados debería ser >= 20")
    print(f"   - Se escanearon {num_ports} puertos desde tu IP hacia {host}")
    
    if host.lower() in ["localhost", "127.0.0.1"]:
        print("\n⚠️  NOTA: Si NO ves la alerta, es porque escaneaste 'localhost'.")
        print("   El tráfico loopback no pasa por la interfaz física que monitorea el sniffer.")
        if local_ip:
            print(f"   💡 Solución: Ejecuta de nuevo escaneando '{local_ip}' o otra IP en tu red.")
    
    print("\n" + "=" * 70 + "\n")

def main():
    # Obtener IP local automáticamente
    local_ip = get_local_ip()
    
    if len(sys.argv) > 1:
        target = sys.argv[1]
        # Si el usuario ingresa "localhost" o "127.0.0.1", advertir
        if target.lower() in ["localhost", "127.0.0.1"]:
            print("⚠️  ADVERTENCIA: Escanear 'localhost' o '127.0.0.1' puede no ser detectado")
            print("   porque el tráfico loopback no pasa por la interfaz de red física.")
            if local_ip:
                print(f"   💡 Sugerencia: Usa tu IP de red '{local_ip}' o escanea otra IP en tu red.")
                print(f"   Ejemplo: python test_port_scan.py {local_ip}")
            print()
    else:
        print("=" * 70)
        print("  SIMULADOR DE PORT SCAN - PRUEBA DE DETECCIÓN")
        print("=" * 70)
        print("\nEste script simula un escaneo de puertos para probar")
        print("que el sniffer detecta correctamente las anomalías.\n")
        
        if local_ip:
            print(f"📍 Tu IP de red detectada: {local_ip}")
            print("   (Recomendado usar esta IP o escanear otra IP en tu red)")
            print("   ⚠️  NO uses 'localhost' o '127.0.0.1' - el sniffer no lo detectará\n")
        
        target = input("Ingresa la IP o hostname a escanear: ").strip()
        if not target:
            print("❌ No se ingresó ningún objetivo.")
            return
        
        # Advertir si usa localhost
        if target.lower() in ["localhost", "127.0.0.1"]:
            print("\n⚠️  ADVERTENCIA: 'localhost' puede no ser detectado por el sniffer")
            print("   porque el tráfico loopback no pasa por la interfaz física.")
            if local_ip:
                print(f"   💡 Mejor opción: Usa '{local_ip}' o escanea otra IP en tu red.")
            respuesta = input("\n¿Continuar de todas formas? (s/n): ").strip().lower()
            if respuesta not in ['s', 'si', 'sí', 'y', 'yes']:
                print("❌ Cancelado. Prueba con una IP de red en lugar de localhost.")
                return
    
    # Por defecto escaneamos 30 puertos para activar la detección (umbral: 20)
    num_ports = 30
    
    if len(sys.argv) > 2:
        try:
            num_ports = int(sys.argv[2])
        except ValueError:
            print(f"⚠️  Número de puertos inválido, usando default: {num_ports}")
    
    try:
        port_scan_test(target, num_ports, 1, local_ip)
    except KeyboardInterrupt:
        print("\n\n⚠️  Escaneo interrumpido por el usuario.")
    except Exception as e:
        print(f"\n❌ Error durante el escaneo: {e}")

if __name__ == "__main__":
    main()

