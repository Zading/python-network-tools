import socket
import threading
import time
from queue import Queue
from datetime import datetime

# Diccionario extendido de servicios conocidos
SERVICIOS_COMUNES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
    27017: "MongoDB",
}

# Puertos comunes predefinidos
PUERTOS_COMUNES = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 
                   1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]

PUERTOS_TOP_100 = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543,
    544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
    1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128,
    3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 6000, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888,
    9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157
]

def obtener_banner(sock, port):
    """
    Intenta obtener un banner del servicio según el protocolo del puerto.
    """
    try:
        # Timeout corto para banners
        sock.settimeout(1)
        
        # Protocolos específicos
        if port == 21:  # FTP
            banner = sock.recv(1024).decode(errors="ignore").strip()
            return banner
        elif port == 22:  # SSH
            banner = sock.recv(1024).decode(errors="ignore").strip()
            return banner
        elif port == 25 or port == 587:  # SMTP
            sock.send(b"EHLO test\r\n")
            banner = sock.recv(1024).decode(errors="ignore").strip()
            return banner
        elif port == 80 or port == 8080:  # HTTP
            sock.send(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            banner = sock.recv(1024).decode(errors="ignore").strip()
            # Extraer solo la primera línea (status)
            if "\n" in banner:
                banner = banner.split("\n")[0]
            return banner
        elif port == 443 or port == 8443:  # HTTPS
            # HTTPS requiere SSL, solo intentar conexión básica
            return "HTTPS (SSL/TLS)"
        elif port == 3306:  # MySQL
            banner = sock.recv(1024).decode(errors="ignore").strip()
            return banner
        else:
            # Intento genérico
            sock.send(b"\r\n")
            banner = sock.recv(1024).decode(errors="ignore").strip()
            if banner:
                return banner[:100]  # Limitar tamaño
    except:
        pass
    return None


def escanear_puerto(ip, port, resultados, banner=False, timeout=1.0):
    """
    Escanea un puerto y opcionalmente intenta obtener un banner.
    Retorna True si el puerto está abierto, False si no.
    """
    start_time = time.time()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        
        if result == 0:  # Puerto abierto
            response_time = (time.time() - start_time) * 1000  # en ms
            
            info = {
                "port": port,
                "service": SERVICIOS_COMUNES.get(port, "Desconocido"),
                "banner": None,
                "response_time": round(response_time, 2)
            }

            if banner:
                info["banner"] = obtener_banner(sock, port)

            resultados.append(info)
            sock.close()
            return True
        else:
            sock.close()
            return False
    except socket.timeout:
        return False
    except Exception:
        return False


def worker(ip, q, resultados, banner, progress_lock, progress_counter, timeout):
    """Hilo trabajador para escanear puertos"""
    while True:
        try:
            port = q.get(timeout=1)
        except:
            break
        
        if escanear_puerto(ip, port, resultados, banner, timeout):
            pass  # Puerto abierto, ya agregado a resultados
        
        with progress_lock:
            progress_counter[0] += 1
        
        q.task_done()


def resolver_dominio(hostname):
    """
    Resuelve un nombre de dominio a una dirección IP.
    """
    try:
        ip = socket.gethostbyname(hostname)
        return ip
    except socket.gaierror:
        return None


def mostrar_progreso(actual, total, encontrados):
    """
    Muestra una barra de progreso simple sin dependencias externas.
    """
    porcentaje = (actual / total) * 100 if total > 0 else 0
    barra_largo = 50
    lleno = int(barra_largo * actual / total) if total > 0 else 0
    barra = "█" * lleno + "░" * (barra_largo - lleno)
    print(f"\r[{barra}] {porcentaje:.1f}% - Escaneados: {actual}/{total} - Encontrados: {encontrados}", end='', flush=True)


def main():
    print("\n" + "=" * 70)
    print("  ESCÁNER DE PUERTOS ABIERTOS")
    print("=" * 70)
    print("\nOpciones de escaneo:")
    print("  1. Puertos comunes (22 puertos más usados)")
    print("  2. Top 100 puertos")
    print("  3. Rango personalizado")
    print("  4. Todos los puertos (1-65535) - LENTO")
    print()
    
    opcion = input("Selecciona una opción (1-4): ").strip()
    
    # Determinar rango de puertos
    if opcion == "1":
        puertos = PUERTOS_COMUNES
        print(f"\n✓ Escaneando {len(puertos)} puertos comunes...")
    elif opcion == "2":
        puertos = PUERTOS_TOP_100
        print(f"\n✓ Escaneando top {len(puertos)} puertos...")
    elif opcion == "3":
        start = int(input("Puerto inicial: "))
        end = int(input("Puerto final: "))
        puertos = list(range(start, end + 1))
        print(f"\n✓ Escaneando {len(puertos)} puertos del rango {start}-{end}...")
    elif opcion == "4":
        puertos = list(range(1, 65536))
        print(f"\n⚠️  Escaneando TODOS los puertos (1-65535) - Esto tomará mucho tiempo...")
        confirmar = input("¿Continuar? (s/n): ").strip().lower()
        if confirmar not in ['s', 'si', 'sí', 'y', 'yes']:
            print("Escaneo cancelado.")
            return
    else:
        print("Opción no válida. Usando puertos comunes por defecto.")
        puertos = PUERTOS_COMUNES
    
    # Obtener IP o dominio
    host = input("\nIngresa la IP o dominio a escanear: ").strip()
    if not host:
        print("❌ No se ingresó ninguna dirección.")
        return
    
    # Resolver dominio si es necesario
    ip = host
    if not host.replace('.', '').isdigit():
        print(f"Resolviendo dominio '{host}'...")
        ip = resolver_dominio(host)
        if not ip:
            print(f"❌ No se pudo resolver el dominio '{host}'")
            return
        print(f"✓ {host} -> {ip}")
    
    # Opciones adicionales
    modo_banner = input("\n¿Intentar obtener banners? (s/n): ").strip().lower() in ['s', 'si', 'sí', 'y', 'yes']
    timeout_input = input("Timeout por puerto en segundos (Enter para 1.0s): ").strip()
    timeout = float(timeout_input) if timeout_input else 1.0
    
    num_threads_input = input("Número de threads (Enter para 100): ").strip()
    num_threads = int(num_threads_input) if num_threads_input else 100
    num_threads = min(num_threads, len(puertos), 200)  # Limitar a 200 threads máximo
    
    print(f"\n{'=' * 70}")
    print("Iniciando escaneo...")
    print(f"  Objetivo: {host} ({ip})")
    print(f"  Puertos: {len(puertos)}")
    print(f"  Threads: {num_threads}")
    print(f"  Timeout: {timeout}s")
    print(f"  Banners: {'Sí' if modo_banner else 'No'}")
    print("=" * 70 + "\n")
    
    # Configurar cola y resultados
    q = Queue()
    resultados = []
    progress_lock = threading.Lock()
    progress_counter = [0]
    
    # Llenar cola
    for port in puertos:
        q.put(port)
    
    total_puertos = len(puertos)
    start_time = time.time()
    
    # Crear threads
    threads = []
    for _ in range(num_threads):
        t = threading.Thread(
            target=worker,
            args=(ip, q, resultados, modo_banner, progress_lock, progress_counter, timeout)
        )
        t.daemon = True
        t.start()
        threads.append(t)
    
    # Monitorear progreso
    last_progress = 0
    while progress_counter[0] < total_puertos:
        current = progress_counter[0]
        if current != last_progress:
            mostrar_progreso(current, total_puertos, len(resultados))
            last_progress = current
        time.sleep(0.1)
    
    # Esperar que terminen todos los threads
    q.join()
    
    end_time = time.time()
    tiempo_total = end_time - start_time
    
    # Limpiar línea de progreso
    print("\r" + " " * 80 + "\r", end='')
    
    # Ordenar resultados
    resultados.sort(key=lambda x: x["port"])
    
    # Mostrar resultados
    print("\n" + "=" * 70)
    print("  RESULTADOS DEL ESCANEO")
    print("=" * 70)
    print(f"\nTiempo total: {round(tiempo_total, 2)}s")
    print(f"Puertos escaneados: {total_puertos}")
    print(f"Puertos abiertos: {len(resultados)}")
    print(f"Puertos cerrados: {total_puertos - len(resultados)}")
    print(f"Velocidad: {total_puertos/tiempo_total:.1f} puertos/segundo")
    
    if not resultados:
        print("\n❌ No se encontraron puertos abiertos.\n")
        return
    
    print("\n" + "-" * 70)
    print("PUERTOS ABIERTOS:")
    print("-" * 70)
    
    for info in resultados:
        print(f"\n  ✓ Puerto {info['port']:5d} - {info['service']:20s} (Tiempo: {info['response_time']}ms)")
        if info["banner"]:
            banner_clean = info['banner'].replace('\n', ' ').replace('\r', '')[:80]
            print(f"      Banner: {banner_clean}")
    
    print("\n" + "=" * 70)
    
    # Opción de guardar resultados
    guardar = input("\n¿Deseas guardar los resultados en un archivo? (s/n): ").strip().lower()
    if guardar in ['s', 'si', 'sí', 'y', 'yes']:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"escaneo_puertos_{timestamp}.txt"
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("=" * 70 + "\n")
                f.write("  RESULTADOS DEL ESCANEO DE PUERTOS\n")
                f.write("=" * 70 + "\n")
                f.write(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Objetivo: {host} ({ip})\n")
                f.write(f"Puertos escaneados: {total_puertos}\n")
                f.write(f"Puertos abiertos: {len(resultados)}\n")
                f.write(f"Tiempo total: {round(tiempo_total, 2)}s\n")
                f.write("\n" + "=" * 70 + "\n")
                f.write("PUERTOS ABIERTOS:\n")
                f.write("=" * 70 + "\n\n")
                
                for info in resultados:
                    f.write(f"Puerto: {info['port']}\n")
                    f.write(f"  Servicio: {info['service']}\n")
                    f.write(f"  Tiempo de respuesta: {info['response_time']}ms\n")
                    if info['banner']:
                        f.write(f"  Banner: {info['banner']}\n")
                    f.write("-" * 70 + "\n")
            
            print(f"\n✓ Resultados guardados en: {filename}")
        except Exception as e:
            print(f"\n❌ Error al guardar archivo: {e}")
    
    print()


if __name__ == "__main__":
    main()
