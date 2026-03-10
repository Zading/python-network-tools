"""
DNS Resolver UDP - Resuelve nombres de dominio a direcciones IP usando DNS sobre UDP

Este módulo implementa un resolver DNS básico que construye y parsea
paquetes DNS manualmente usando sockets UDP.

Autor: Curso Python Cursor
"""

import socket
import random
import struct
import sys


# Códigos de error DNS (RFC 1035)
DNS_ERROR_CODES = {
    0: "No Error",
    1: "Format Error",
    2: "Server Failure",
    3: "Name Error (NXDOMAIN)",
    4: "Not Implemented",
    5: "Refused"
}


def validate_domain(domain):
    """
    Valida que el dominio tenga un formato básico correcto.
    
    Args:
        domain (str): Dominio a validar
        
    Returns:
        bool: True si el dominio es válido, False en caso contrario
    """
    if not domain or len(domain) > 253:
        return False
    
    # Verificar que no empiece ni termine con punto
    if domain.startswith('.') or domain.endswith('.'):
        return False
    
    # Verificar que tenga al menos un punto (dominio completo)
    if '.' not in domain:
        return False
    
    # Verificar que cada parte tenga entre 1 y 63 caracteres
    parts = domain.split('.')
    for part in parts:
        if not part or len(part) > 63:
            return False
        # Verificar caracteres válidos (simplificado)
        if not all(c.isalnum() or c in '-_' for c in part):
            return False
    
    return True


def build_dns_query(domain, qtype=1):
    """
    Construye un paquete de consulta DNS.
    
    Args:
        domain (str): Dominio a resolver
        qtype (int): Tipo de consulta (1=A, 28=AAAA, etc.)
        
    Returns:
        tuple: (transaction_id, packet_bytes)
    """
    # Identificador aleatorio para asociar respuesta con consulta
    transaction_id = random.randint(0, 65535)

    # Flags: 0x0100 -> consulta estándar, recursiva solicitada
    # Bit 0: QR (0 = query)
    # Bit 1-4: Opcode (0000 = standard query)
    # Bit 5: AA (0 = no authoritative)
    # Bit 6: TC (0 = not truncated)
    # Bit 7: RD (1 = recursion desired)
    flags = 0x0100

    # Contadores del header DNS
    qdcount = 1  # Número de preguntas
    ancount = 0  # Número de respuestas
    nscount = 0  # Número de registros de autoridad
    arcount = 0  # Número de registros adicionales

    # Empaquetar header DNS (12 bytes)
    header = struct.pack(">HHHHHH", transaction_id, flags, qdcount, 
                        ancount, nscount, arcount)

    # Construir QNAME (nombre del dominio en formato DNS)
    qname = b""
    for part in domain.split("."):
        if len(part) > 63:
            raise ValueError(f"Parte del dominio demasiado larga: {part}")
        qname += struct.pack("B", len(part)) + part.encode('ascii')
    qname += b"\x00"  # Byte final null

    # QTYPE y QCLASS
    qclass = 1  # IN (Internet)

    # Construir sección de pregunta
    question = qname + struct.pack(">HH", qtype, qclass)

    return transaction_id, header + question


def parse_name(data, offset):
    """
    Parsea un nombre DNS, manejando compresión (RFC 1035).
    
    Args:
        data (bytes): Datos del paquete DNS
        offset (int): Offset donde comienza el nombre
        
    Returns:
        tuple: (nombre_decodificado, nuevo_offset)
    """
    name_parts = []
    original_offset = offset
    jumped = False
    
    while True:
        if offset >= len(data):
            raise ValueError("Offset fuera de rango al parsear nombre")
        
        length = data[offset]
        
        # Compresión DNS: los dos bits más altos en 11 (0xC0)
        if (length & 0xC0) == 0xC0:
            if not jumped:
                original_offset = offset + 2
            # Los siguientes 14 bits son el offset
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumped = True
            continue
        
        # Fin del nombre
        if length == 0:
            offset += 1
            break
        
        # Longitud normal (máximo 63)
        if length > 63:
            raise ValueError(f"Longitud de etiqueta inválida: {length}")
        
        offset += 1
        name_parts.append(data[offset:offset+length].decode('ascii', errors='ignore'))
        offset += length
    
    name = '.'.join(name_parts)
    return_offset = original_offset if jumped else offset
    
    return name, return_offset


def parse_dns_response(data, transaction_id):
    """
    Parsea una respuesta DNS y extrae las direcciones IP.
    
    Args:
        data (bytes): Datos de la respuesta DNS
        transaction_id (int): ID de transacción esperado
        
    Returns:
        list: Lista de direcciones IP encontradas, o None si hay error
    """
    if len(data) < 12:
        print("Error: Respuesta DNS demasiado corta")
        return None
    
    # Parsear header
    resp_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        ">HHHHHH", data[:12]
    )
    
    # Verificar ID de transacción
    if resp_id != transaction_id:
        print(f"Error: ID de transacción no coincide ({resp_id} != {transaction_id})")
        return None
    
    # Verificar que es una respuesta (bit QR = 1)
    if not (flags & 0x8000):
        print("Error: No es una respuesta DNS")
        return None
    
    # Verificar código de error
    rcode = flags & 0x000F
    if rcode != 0:
        error_msg = DNS_ERROR_CODES.get(rcode, f"Error desconocido ({rcode})")
        print(f"Error DNS: {error_msg}")
        return None
    
    # Si no hay respuestas, retornar lista vacía
    if ancount == 0:
        return []
    
    offset = 12
    ips = []
    
    # Saltar la sección de preguntas
    for _ in range(qdcount):
        _, offset = parse_name(data, offset)
        offset += 4  # QTYPE + QCLASS
    
    # Parsear sección de respuestas
    for _ in range(ancount):
        # Parsear nombre (puede estar comprimido)
        _, offset = parse_name(data, offset)
        
        if offset + 10 > len(data):
            print("Error: Datos insuficientes para parsear registro")
            break
        
        # Parsear tipo, clase, TTL y longitud
        rtype, rclass, ttl, rdlength = struct.unpack(
            ">HHIH", data[offset:offset+10]
        )
        offset += 10
        
        if offset + rdlength > len(data):
            print("Error: Longitud de datos excede el tamaño del paquete")
            break
        
        # Tipo A (IPv4)
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ip_bytes = data[offset:offset+4]
            ip = ".".join(str(b) for b in ip_bytes)
            ips.append(ip)
        
        offset += rdlength
    
    return ips


def resolve_dns(domain, server="8.8.8.8", timeout=3, port=53):
    """
    Resuelve un dominio a direcciones IP usando DNS sobre UDP.
    
    Args:
        domain (str): Dominio a resolver
        server (str): Servidor DNS a usar (default: 8.8.8.8 - Google DNS)
        timeout (int): Timeout en segundos (default: 3)
        port (int): Puerto DNS (default: 53)
        
    Returns:
        list: Lista de direcciones IP, o None si hay error
    """
    # Validar dominio
    if not validate_domain(domain):
        print(f"Error: Dominio inválido: {domain}")
        return None
    
    try:
        # Construir consulta DNS
        transaction_id, packet = build_dns_query(domain)
        
        # Crear socket UDP
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        
        try:
            # Enviar consulta
            sock.sendto(packet, (server, port))
            
            # Recibir respuesta
            data, addr = sock.recvfrom(512)
            
            # Verificar que la respuesta viene del servidor correcto
            if addr[0] != server:
                print(f"Advertencia: Respuesta de servidor diferente ({addr[0]})")
            
            # Parsear respuesta
            return parse_dns_response(data, transaction_id)
            
        except socket.timeout:
            print(f"Error: Timeout - El servidor DNS {server} no respondió en {timeout} segundos")
            return None
        except socket.error as e:
            print(f"Error de socket: {e}")
            return None
        finally:
            sock.close()
            
    except ValueError as e:
        print(f"Error al construir consulta DNS: {e}")
        return None
    except Exception as e:
        print(f"Error inesperado: {e}")
        return None


def main():
    """Función principal para uso interactivo."""
    print("=== DNS Resolver UDP ===")
    print("Resuelve nombres de dominio a direcciones IP\n")
    
    try:
        dominio = input("Dominio a resolver: ").strip()
        
        if not dominio:
            print("Error: Debe ingresar un dominio")
            sys.exit(1)
        
        # Opcional: permitir especificar servidor DNS
        server_input = input("Servidor DNS (Enter para usar 8.8.8.8): ").strip()
        server = server_input if server_input else "8.8.8.8"
        
        print(f"\nResolviendo {dominio} usando {server}...")
        ips = resolve_dns(dominio, server)
        
        if ips:
            print(f"\n✓ IP(s) encontradas para {dominio}:")
            for ip in ips:
                print(f"   • {ip}")
        else:
            print(f"\n✗ No se pudo resolver el dominio {dominio}")
            
    except KeyboardInterrupt:
        print("\n\nOperación cancelada por el usuario")
        sys.exit(0)
    except Exception as e:
        print(f"\nError: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
