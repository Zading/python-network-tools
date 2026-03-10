import csv
import ipaddress
import textwrap
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

def validar_ip(ip_str):
    """
    Valida una dirección IP y retorna el objeto IPv4Address si es válida.
    """
    try:
        return ipaddress.IPv4Address(ip_str)
    except:
        return None

def validar_mascara(mask_str):
    """
    Valida y convierte una máscara a notación CIDR (prefix).
    Acepta formato CIDR (/24) o decimal (255.255.255.0).
    """
    if not mask_str:
        return None
    
    # Si empieza con /, es formato CIDR
    if mask_str.startswith("/"):
        try:
            prefix = int(mask_str[1:])
            if 0 <= prefix <= 32:
                return prefix
            return None
        except:
            return None
    
    # Intentar como máscara decimal
    try:
        mask_obj = ipaddress.IPv4Address(mask_str)
        # Verificar que sea una máscara válida
        mask_int = int(mask_obj)
        # Una máscara válida debe tener bits consecutivos a la izquierda
        mask_bin = bin(mask_int)[2:].zfill(32)
        if '01' in mask_bin:  # Si hay un 0 seguido de 1, no es válida
            return None
        # Contar bits en 1
        prefix = mask_bin.count('1')
        return prefix
    except:
        return None

def clase_ip(ip):
    """
    Determina la clase de la IP (A, B, C, D, E).
    """
    first_octet = int(str(ip).split(".")[0])
    if 1 <= first_octet <= 126:
        return "A"
    elif 128 <= first_octet <= 191:
        return "B"
    elif 192 <= first_octet <= 223:
        return "C"
    elif 224 <= first_octet <= 239:
        return "D (Multicast)"
    elif 240 <= first_octet <= 255:
        return "E (Experimental/Reservada)"
    return "Desconocida"

def tipo_red(ip):
    """
    Determina el tipo de red con más detalle.
    """
    if ip.is_loopback:
        return "Loopback (127.0.0.0/8)"
    elif ip.is_private:
        if ipaddress.IPv4Address('10.0.0.0') <= ip <= ipaddress.IPv4Address('10.255.255.255'):
            return "Privada - Clase A (10.0.0.0/8)"
        elif ipaddress.IPv4Address('172.16.0.0') <= ip <= ipaddress.IPv4Address('172.31.255.255'):
            return "Privada - Clase B (172.16.0.0/12)"
        elif ipaddress.IPv4Address('192.168.0.0') <= ip <= ipaddress.IPv4Address('192.168.255.255'):
            return "Privada - Clase C (192.168.0.0/16)"
        else:
            return "Privada (RFC 1918)"
    elif ip.is_multicast:
        return "Multicast (224.0.0.0/4)"
    elif ip.is_link_local:
        return "Link-Local (169.254.0.0/16)"
    elif ip.is_reserved:
        return "Reservada"
    elif ipaddress.IPv4Address('240.0.0.0') <= ip <= ipaddress.IPv4Address('255.255.255.254'):
        return "Experimental/Reservada"
    else:
        return "Pública"

def calcular_wildcard(mask):
    """
    Calcula la máscara wildcard (inversa de la máscara de subred).
    """
    mask_int = int(mask)
    wildcard_int = 0xFFFFFFFF ^ mask_int
    return ipaddress.IPv4Address(wildcard_int)

def parsear_entrada(entrada):
    """
    Intenta parsear una entrada que puede contener IP y máscara juntas.
    Ejemplos: "192.168.1.1/24" o "192.168.1.1 255.255.255.0"
    """
    entrada = entrada.strip()
    
    # Si contiene /, separar IP y CIDR
    if '/' in entrada:
        parts = entrada.split('/', 1)
        return parts[0].strip(), '/' + parts[1].strip()
    
    # Si contiene espacio, separar IP y máscara
    if ' ' in entrada:
        parts = entrada.split(' ', 1)
        return parts[0].strip(), parts[1].strip()
    
    return entrada, None

def analizar(ip, prefix):
    """
    Analiza una IP y su prefijo, retornando información completa.
    """
    red = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
    
    # Calcular hosts
    hosts = list(red.hosts())
    primer_host = hosts[0] if hosts else None
    ultimo_host = hosts[-1] if hosts else None
    num_hosts = len(hosts)
    
    # Calcular wildcard
    wildcard = calcular_wildcard(red.netmask)
    
    # Información adicional
    info = {
        "Dirección IP": str(ip),
        "Prefijo CIDR": f"/{prefix}",
        "Máscara de subred": str(red.netmask),
        "Wildcard mask": str(wildcard),
        "Dirección de red": str(red.network_address),
        "Dirección de broadcast": str(red.broadcast_address),
        "Primer host usable": str(primer_host) if primer_host else "N/A (red muy pequeña)",
        "Último host usable": str(ultimo_host) if ultimo_host else "N/A (red muy pequeña)",
        "Total de hosts": f"{num_hosts:,}" if num_hosts > 0 else "0",
        "Total de direcciones": f"{red.num_addresses:,}",
        "Clase de IP": clase_ip(ip),
        "Tipo de red": tipo_red(ip),
        "Es privada": "Sí" if ip.is_private else "No",
        "Es loopback": "Sí" if ip.is_loopback else "No",
        "Es multicast": "Sí" if ip.is_multicast else "No",
        "Es link-local": "Sí" if ip.is_link_local else "No",
        "Es reservada": "Sí" if ip.is_reserved else "No",
    }
    
    return info, red

def formatear_resultado_analisis(datos, red):
    """
    Devuelve el texto del análisis en formato legible.
    """
    line = "=" * 70
    partes = [
        line,
        "  ANALISIS COMPLETO DE LA DIRECCION IP",
        line,
        "",
        "INFORMACION BASICA",
        "-" * 70,
        f"Direccion IP:        {datos['Dirección IP']}",
        f"Prefijo CIDR:        {datos['Prefijo CIDR']}",
        f"Mascara de subred:   {datos['Máscara de subred']}",
        f"Wildcard mask:       {datos['Wildcard mask']}",
        "",
        "INFORMACION DE RED",
        "-" * 70,
        f"Direccion de red:    {datos['Dirección de red']}",
        f"Broadcast:           {datos['Dirección de broadcast']}",
        f"Primer host usable:  {datos['Primer host usable']}",
        f"Ultimo host usable:  {datos['Último host usable']}",
        "",
        "CAPACIDAD",
        "-" * 70,
        f"Hosts utilizables:   {datos['Total de hosts']}",
        f"Total direcciones:   {datos['Total de direcciones']}",
        "",
        "CLASIFICACION",
        "-" * 70,
        f"Clase de IP:         {datos['Clase de IP']}",
        f"Tipo de red:         {datos['Tipo de red']}",
        "",
        "PROPIEDADES",
        "-" * 70,
        f"Es privada:          {datos['Es privada']}",
        f"Es loopback:         {datos['Es loopback']}",
        f"Es multicast:        {datos['Es multicast']}",
        f"Es link-local:       {datos['Es link-local']}",
        f"Es reservada:        {datos['Es reservada']}",
        "",
        line,
        "",
    ]
    return "\n".join(partes)

def calcular_subredes_vlsm(red_base, requerimientos):
    """
    Calcula subredes VLSM (Variable Length Subnet Masking).
    
    Args:
        red_base: Objeto IPv4Network de la red base
        requerimientos: Lista de tuplas (nombre, num_hosts) con los requerimientos
    
    Returns:
        Lista de diccionarios con información de cada subred
    """
    # Ordenar requerimientos de mayor a menor (importante para VLSM)
    requerimientos_ordenados = sorted(requerimientos, key=lambda x: x[1], reverse=True)
    
    subredes = []
    direcciones_usadas = set()
    siguiente_direccion = red_base.network_address
    
    for nombre, num_hosts in requerimientos_ordenados:
        # Calcular el prefijo necesario
        # Necesitamos: num_hosts + 1 (primer host) + 1 (último host) = num_hosts + 2
        # Pero en realidad necesitamos 2^bits >= num_hosts + 2
        hosts_necesarios = num_hosts + 2  # +2 para red y broadcast
        bits_hosts = (hosts_necesarios - 1).bit_length()  # Bits necesarios para hosts
        nuevo_prefix = 32 - bits_hosts
        
        # Asegurar que el prefijo sea válido
        if nuevo_prefix <= red_base.prefixlen:
            nuevo_prefix = red_base.prefixlen + 1
        
        if nuevo_prefix > 30:
            subredes.append({
                "nombre": nombre,
                "error": f"No se puede crear subred para {num_hosts} hosts (prefijo máximo /30)"
            })
            continue
        
        # Buscar la siguiente dirección disponible
        while siguiente_direccion in red_base:
            try:
                # Intentar crear la subred desde esta dirección
                subred = ipaddress.IPv4Network(f"{siguiente_direccion}/{nuevo_prefix}", strict=False)
                
                # Verificar que esté dentro de la red base
                if not (subred.subnet_of(red_base) or subred == red_base):
                    siguiente_direccion = siguiente_direccion + (1 << (32 - nuevo_prefix))
                    continue
                
                # Verificar que no se solape con subredes anteriores
                solapamiento = False
                for subred_anterior in subredes:
                    if "error" not in subred_anterior:
                        subred_ant = ipaddress.IPv4Network(f"{subred_anterior['red']}/{subred_anterior['prefijo'][1:]}")
                        if subred.overlaps(subred_ant):
                            solapamiento = True
                            break
                
                if solapamiento:
                    siguiente_direccion = subred.broadcast_address + 1
                    continue
                
                # Verificar que tenga suficientes hosts
                hosts = list(subred.hosts())
                if len(hosts) >= num_hosts:
                    # Subred válida encontrada
                    rango_hosts = (
                        f"{hosts[0]} - {hosts[-1]}" if hosts else "N/A"
                    )
                    subred_info = {
                        "nombre": nombre,
                        "red": str(subred.network_address),
                        "prefijo": f"/{subred.prefixlen}",
                        "mascara": str(subred.netmask),
                        "broadcast": str(subred.broadcast_address),
                        "primer_host": str(hosts[0]) if hosts else "N/A",
                        "ultimo_host": str(hosts[-1]) if hosts else "N/A",
                        "gateway": str(hosts[0]) if hosts else "N/A",
                        "hosts_disponibles": len(hosts),
                        "hosts_requeridos": num_hosts,
                        "utilizacion": f"{(num_hosts / len(hosts) * 100):.1f}%" if hosts else "0%",
                        "rango_red": f"{subred.network_address} - {subred.broadcast_address}",
                        "rango_hosts": rango_hosts,
                    }
                    subredes.append(subred_info)
                    
                    # Actualizar siguiente dirección
                    siguiente_direccion = subred.broadcast_address + 1
                    break
                else:
                    siguiente_direccion = subred.broadcast_address + 1
                    
            except (ValueError, ipaddress.NetmaskValueError):
                siguiente_direccion = siguiente_direccion + 1
                continue
            
            # Si llegamos aquí, avanzar a la siguiente dirección
            siguiente_direccion = siguiente_direccion + 1
        
        # Si no se encontró subred válida
        if len(subredes) == 0 or "error" in subredes[-1] or subredes[-1].get("nombre") != nombre:
            if len(subredes) == 0 or subredes[-1].get("nombre") != nombre:
                subredes.append({
                    "nombre": nombre,
                    "error": f"No se pudo asignar subred para {num_hosts} hosts (sin espacio disponible)"
                })
    
    return subredes


def calcular_subredes_fijas(red_base, num_subredes):
    """
    Calcula N subredes de tamaño igual dividiendo la red base.
    
    Args:
        red_base: Objeto IPv4Network de la red base
        num_subredes: Número de subredes a crear
    
    Returns:
        Lista de diccionarios con información de cada subred
    """
    # Calcular el nuevo prefijo necesario
    bits_necesarios = num_subredes.bit_length()
    nuevo_prefix = red_base.prefixlen + bits_necesarios
    
    if nuevo_prefix > 30:
        return None  # No se pueden crear tantas subredes
    
    try:
        subredes_objetos = list(red_base.subnets(new_prefix=nuevo_prefix))
        subredes = []
        
        for i, subred in enumerate(subredes_objetos[:num_subredes], 1):
            hosts = list(subred.hosts())
            subred_info = {
                "numero": i,
                "red": str(subred.network_address),
                "prefijo": f"/{subred.prefixlen}",
                "mascara": str(subred.netmask),
                "broadcast": str(subred.broadcast_address),
                "primer_host": str(hosts[0]) if hosts else "N/A",
                "ultimo_host": str(hosts[-1]) if hosts else "N/A",
                "gateway": str(hosts[0]) if hosts else "N/A",
                "hosts_disponibles": len(hosts),
                "rango": f"{subred.network_address} - {subred.broadcast_address}",
                "rango_hosts": f"{hosts[0]} - {hosts[-1]}" if hosts else "N/A",
            }
            subredes.append(subred_info)
        
        return subredes
    except Exception as e:
        return None


def formatear_vlsm_resumen(subredes, red_base):
    line = "=" * 80
    total_hosts_asignados = 0
    total_hosts_disponibles = 0
    for subred in subredes:
        if "error" not in subred:
            total_hosts_asignados += subred["hosts_requeridos"]
            total_hosts_disponibles += subred["hosts_disponibles"]
    eficiencia = "N/A"
    if total_hosts_disponibles > 0:
        eficiencia = f"{(total_hosts_asignados / total_hosts_disponibles * 100):.1f}%"
    partes = [
        line,
        "  RESULTADO DEL CALCULO VLSM",
        line,
        f"Red base: {red_base}",
        f"Total de direcciones disponibles: {red_base.num_addresses:,}",
        f"Hosts utilizables en red base: {len(list(red_base.hosts())):,}",
        "",
        f"Total hosts requeridos: {total_hosts_asignados:,}",
        f"Total hosts asignados: {total_hosts_disponibles:,}",
        f"Eficiencia: {eficiencia}",
        "",
        "DETALLE DE SUBREDES",
        "-" * 80,
    ]
    for subred in subredes:
        if "error" in subred:
            partes.append(f"{subred['nombre']}: {subred['error']}")
            continue
        partes.extend(
            [
                f"Subred: {subred['nombre']}",
                f"  Red: {subred['red']}{subred['prefijo']}",
                f"  Mascara: {subred['mascara']}",
                f"  Broadcast: {subred['broadcast']}",
                f"  Primer host: {subred['primer_host']}",
                f"  Ultimo host: {subred['ultimo_host']}",
                f"  Gateway: {subred['gateway']}",
                f"  Hosts: {subred['hosts_requeridos']}/{subred['hosts_disponibles']}",
                f"  Utilizacion: {subred['utilizacion']}",
                f"  Rango red: {subred['rango_red']}",
                f"  Rango hosts: {subred['rango_hosts']}",
                "  Listado completo:",
            ]
        )
        try:
            net = ipaddress.IPv4Network(f"{subred['red']}/{subred['prefijo'][1:]}", strict=False)
            for tipo, direccion in generar_lista_direcciones(net):
                partes.append(f"    {tipo}: {direccion}")
        except Exception:
            partes.append("    No disponible.")
        partes.append("-" * 80)
    return "\n".join(partes) + "\n"


def formatear_subredes_fijas(subredes, red_base):
    line = "=" * 80
    partes = [
        line,
        "  RESULTADO DEL CALCULO DE SUBREDES",
        line,
        f"Red base: {red_base}",
        f"Numero de subredes creadas: {len(subredes)}",
        "",
        "DETALLE DE SUBREDES",
        "-" * 80,
    ]
    for subred in subredes:
        partes.extend(
            [
                f"Subred #{subred['numero']}",
                f"  Red: {subred['red']}{subred['prefijo']}",
                f"  Mascara: {subred['mascara']}",
                f"  Broadcast: {subred['broadcast']}",
                f"  Primer host: {subred['primer_host']}",
                f"  Ultimo host: {subred['ultimo_host']}",
                f"  Gateway: {subred['gateway']}",
                f"  Hosts disponibles: {subred['hosts_disponibles']}",
                f"  Rango: {subred['rango']}",
                f"  Rango hosts: {subred['rango_hosts']}",
                "  Listado completo:",
            ]
        )
        try:
            net = ipaddress.IPv4Network(f"{subred['red']}/{subred['prefijo'][1:]}", strict=False)
            for tipo, direccion in generar_lista_direcciones(net):
                partes.append(f"    {tipo}: {direccion}")
        except Exception:
            partes.append("    No disponible.")
        partes.append("-" * 80)
    return "\n".join(partes) + "\n"


def convertir_decimal_a_binario(ip_decimal):
    """
    Convierte una dirección IP o máscara de decimal a binario.
    
    Args:
        ip_decimal: String con IP en formato decimal (ej: "192.168.1.1")
    
    Returns:
        String con IP en formato binario (ej: "11000000.10101000.00000001.00000001")
    """
    try:
        ip_obj = ipaddress.IPv4Address(ip_decimal)
        octetos = str(ip_obj).split('.')
        octetos_binarios = [format(int(octeto), '08b') for octeto in octetos]
        return '.'.join(octetos_binarios)
    except:
        return None

def convertir_binario_a_decimal(ip_binario):
    """
    Convierte una dirección IP o máscara de binario a decimal.
    
    Args:
        ip_binario: String con IP en formato binario (ej: "11000000.10101000.00000001.00000001")
    
    Returns:
        String con IP en formato decimal (ej: "192.168.1.1")
    """
    try:
        # Remover puntos y espacios si existen
        ip_binario = ip_binario.replace('.', '').replace(' ', '')
        
        # Validar que solo contenga 0s y 1s y tenga exactamente 32 bits
        if len(ip_binario) != 32 or not all(c in '01' for c in ip_binario):
            return None
        
        # Convertir cada octeto (8 bits) a decimal
        octetos = []
        for i in range(0, 32, 8):
            octeto_bin = ip_binario[i:i+8]
            octeto_dec = int(octeto_bin, 2)
            octetos.append(str(octeto_dec))
        
        ip_decimal = '.'.join(octetos)
        
        # Validar que sea una IP válida
        ipaddress.IPv4Address(ip_decimal)
        return ip_decimal
    except:
        return None

def detectar_formato(entrada):
    """
    Detecta si la entrada está en formato binario o decimal.
    
    Returns:
        "binario", "decimal" o None
    """
    entrada_limpia = entrada.replace('.', '').replace(' ', '')
    
    # Si solo contiene 0s y 1s y tiene 32 caracteres, es binario
    if len(entrada_limpia) == 32 and all(c in '01' for c in entrada_limpia):
        return "binario"
    
    # Si contiene solo números y puntos, intentar como decimal
    if all(c in '0123456789.' for c in entrada):
        try:
            ipaddress.IPv4Address(entrada)
            return "decimal"
        except:
            pass
    
    return None


def exportar_texto_pdf(texto, filename, titulo="Reporte"):
    try:
        from reportlab.lib.pagesizes import A4  # type: ignore[import]
        from reportlab.pdfgen import canvas  # type: ignore[import]
    except ImportError:
        return False, (
            "No se encontro reportlab. Instala con:\n"
            "pip install reportlab"
        )
    width, height = A4
    margen_x = 50
    margen_y = 50
    y = height - margen_y
    c = canvas.Canvas(filename, pagesize=A4)
    c.setFont("Helvetica-Bold", 14)
    c.drawString(margen_x, y, titulo)
    y -= 24
    c.setFont("Helvetica", 10)
    for linea in texto.splitlines():
        partes = textwrap.wrap(linea, width=110) or [""]
        for parte in partes:
            if y <= margen_y:
                c.showPage()
                y = height - margen_y
                c.setFont("Helvetica", 10)
            c.drawString(margen_x, y, parte)
            y -= 14
    c.save()
    return True, None


def exportar_excel_analisis(data_dict, filename, titulo="Analisis IP"):
    try:
        from openpyxl import Workbook  # type: ignore[import]
    except ImportError:
        return False, (
            "No se encontro openpyxl. Instala con:\n"
            "pip install openpyxl"
        )
    wb = Workbook()
    ws = wb.active
    ws.title = "Resumen"
    ws.append([titulo])
    ws.append(["Campo", "Valor"])
    for key, value in data_dict.items():
        ws.append([key, value])
    wb.save(filename)
    return True, None


def generar_lista_direcciones(subred):
    direcciones = []
    red = subred.network_address
    broadcast = subred.broadcast_address
    hosts = list(subred.hosts())
    gateway = hosts[0] if hosts else None
    direcciones.append(("Red", str(red)))
    if gateway:
        direcciones.append(("Gateway", str(gateway)))
    for host in hosts:
        if gateway and host == gateway:
            continue
        direcciones.append(("Host", str(host)))
    direcciones.append(("Broadcast", str(broadcast)))
    return direcciones


def exportar_excel_subredes(subredes, filename, titulo="Subredes", incluir_hosts=False):
    try:
        from openpyxl import Workbook  # type: ignore[import]
    except ImportError:
        return False, (
            "No se encontro openpyxl. Instala con:\n"
            "pip install openpyxl"
        )
    wb = Workbook()
    ws = wb.active
    ws.title = "Resumen"
    ws.append([titulo])
    encabezado = [
        "Subred",
        "Red",
        "Prefijo",
        "Mascara",
        "Broadcast",
        "Primer host",
        "Ultimo host",
        "Gateway",
        "Rango red",
        "Rango hosts",
        "Hosts requeridos",
        "Hosts disponibles",
        "Utilizacion",
        "Estado",
    ]
    ws.append(encabezado)
    for subred in subredes:
        if "error" in subred:
            ws.append([subred["nombre"], "", "", "", "", "", "", "", "", "", "", "", subred["error"]])
            continue
        ws.append(
            [
                subred.get("nombre") or subred.get("numero"),
                subred["red"],
                subred["prefijo"],
                subred["mascara"],
                subred["broadcast"],
                subred["primer_host"],
                subred["ultimo_host"],
                subred.get("gateway", ""),
                subred.get("rango_red", subred.get("rango", "")),
                subred.get("rango_hosts", ""),
                subred.get("hosts_requeridos", ""),
                subred["hosts_disponibles"],
                subred.get("utilizacion", ""),
                "OK",
            ]
        )
    if incluir_hosts:
        ws_hosts = wb.create_sheet(title="Hosts")
        ws_hosts.append(["Subred", "Tipo", "Direccion"])
        for subred in subredes:
            if "error" in subred:
                continue
            net = ipaddress.IPv4Network(f"{subred['red']}/{subred['prefijo'][1:]}", strict=False)
            for tipo, direccion in generar_lista_direcciones(net):
                ws_hosts.append([subred.get("nombre") or subred.get("numero"), tipo, direccion])
    wb.save(filename)
    return True, None


def exportar_dict_csv(data_dict, filename):
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Campo", "Valor"])
        for key, value in data_dict.items():
            writer.writerow([key, value])


def exportar_vlsm_csv(subredes, filename):
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "Subred",
                "Red",
                "Prefijo",
                "Mascara",
                "Broadcast",
                "Primer host",
                "Ultimo host",
                "Gateway",
                "Rango red",
                "Rango hosts",
                "Hosts requeridos",
                "Hosts disponibles",
                "Utilizacion",
                "Estado",
            ]
        )
        for subred in subredes:
            if "error" in subred:
                writer.writerow([subred["nombre"], "", "", "", "", "", "", "", "", "", "", "", subred["error"]])
            else:
                writer.writerow(
                    [
                        subred["nombre"],
                        subred["red"],
                        subred["prefijo"],
                        subred["mascara"],
                        subred["broadcast"],
                        subred["primer_host"],
                        subred["ultimo_host"],
                        subred["gateway"],
                        subred["rango_red"],
                        subred["rango_hosts"],
                        subred["hosts_requeridos"],
                        subred["hosts_disponibles"],
                        subred["utilizacion"],
                        "OK",
                    ]
                )


def exportar_fijas_csv(subredes, filename):
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "Numero",
                "Red",
                "Prefijo",
                "Mascara",
                "Broadcast",
                "Primer host",
                "Ultimo host",
                "Gateway",
                "Hosts disponibles",
                "Rango",
                "Rango hosts",
            ]
        )
        for subred in subredes:
            writer.writerow(
                [
                    subred["numero"],
                    subred["red"],
                    subred["prefijo"],
                    subred["mascara"],
                    subred["broadcast"],
                    subred["primer_host"],
                    subred["ultimo_host"],
                    subred["gateway"],
                    subred["hosts_disponibles"],
                    subred["rango"],
                    subred["rango_hosts"],
                ]
            )

class ValidadorIPApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Validador y Analizador de Direcciones IP")
        self.geometry("1050x740")
        self.minsize(980, 680)
        self.analysis_data = None
        self.vlsm_data = None
        self.fijas_data = None
        self._icon_image = None
        self._build_style()
        self._set_app_icon()
        self._build_ui()

    def _build_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TLabel", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10))
        style.configure("TEntry", font=("Segoe UI", 10))
        style.configure("Header.TLabel", font=("Segoe UI", 12, "bold"))

    def _set_app_icon(self):
        icon = tk.PhotoImage(width=32, height=32)
        icon.put("#1f6feb", to=(0, 0, 31, 31))
        icon.put("#ffffff", to=(6, 6, 25, 25))
        icon.put("#1f6feb", to=(10, 10, 21, 21))
        self.iconphoto(True, icon)
        self._icon_image = icon

    def _build_ui(self):
        header = ttk.Frame(self, padding=12)
        header.pack(fill=tk.X)
        ttk.Label(
            header,
            text="Validador y Analizador de Direcciones IP",
            style="Header.TLabel",
        ).pack(side=tk.LEFT)
        ttk.Label(
            header,
            text="Herramienta profesional para campo",
            foreground="#606060",
        ).pack(side=tk.LEFT, padx=12)

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

        self._build_tab_analisis()
        self._build_tab_vlsm()
        self._build_tab_fijas()
        self._build_tab_binario()
        self._build_tab_acerca()

        self.status_var = tk.StringVar(value="Listo.")
        status = ttk.Label(self, textvariable=self.status_var, anchor=tk.W, padding=(12, 6))
        status.pack(fill=tk.X, side=tk.BOTTOM)

    def _set_status(self, msg):
        self.status_var.set(msg)

    def _build_tab_analisis(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="Analisis IP")

        form = ttk.LabelFrame(tab, text="Entrada", padding=12)
        form.pack(fill=tk.X)

        ttk.Label(form, text="IP (con o sin mascara):").grid(row=0, column=0, sticky=tk.W)
        self.ip_entry = ttk.Entry(form, width=38)
        self.ip_entry.grid(row=0, column=1, padx=8, pady=4, sticky=tk.W)

        ttk.Label(form, text="Mascara (opcional):").grid(row=0, column=2, sticky=tk.W)
        self.mask_entry = ttk.Entry(form, width=18)
        self.mask_entry.grid(row=0, column=3, padx=8, pady=4, sticky=tk.W)
        self.mask_entry.insert(0, "/24")

        buttons = ttk.Frame(form)
        buttons.grid(row=0, column=4, padx=8, sticky=tk.E)
        ttk.Button(buttons, text="Analizar", command=self._analizar_ip).pack(side=tk.LEFT, padx=4)
        ttk.Button(buttons, text="Limpiar", command=self._limpiar_analisis).pack(side=tk.LEFT, padx=4)
        ttk.Button(buttons, text="Guardar", command=self._guardar_analisis).pack(side=tk.LEFT, padx=4)
        ttk.Button(buttons, text="CSV", command=self._exportar_analisis_csv).pack(side=tk.LEFT, padx=4)
        ttk.Button(buttons, text="PDF", command=self._exportar_analisis_pdf).pack(side=tk.LEFT, padx=4)
        ttk.Button(buttons, text="XLSX", command=self._exportar_analisis_xlsx).pack(side=tk.LEFT, padx=4)

        output = ttk.LabelFrame(tab, text="Resultados", padding=12)
        output.pack(fill=tk.BOTH, expand=True, pady=8)
        self.analysis_output = ScrolledText(output, height=18, font=("Consolas", 10))
        self.analysis_output.pack(fill=tk.BOTH, expand=True)

    def _build_tab_vlsm(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="VLSM")

        base = ttk.LabelFrame(tab, text="Red base", padding=12)
        base.pack(fill=tk.X)
        ttk.Label(base, text="Red base (ej: 192.168.1.0/24):").grid(row=0, column=0, sticky=tk.W)
        self.vlsm_base_entry = ttk.Entry(base, width=38)
        self.vlsm_base_entry.grid(row=0, column=1, padx=8, pady=4, sticky=tk.W)
        ttk.Label(base, text="Mascara (opcional):").grid(row=0, column=2, sticky=tk.W)
        self.vlsm_mask_entry = ttk.Entry(base, width=12)
        self.vlsm_mask_entry.grid(row=0, column=3, padx=8, pady=4, sticky=tk.W)
        self.vlsm_mask_entry.insert(0, "/24")
        ttk.Button(base, text="Calcular", command=self._calcular_vlsm).grid(row=0, column=4, padx=8)
        ttk.Button(base, text="Limpiar", command=self._limpiar_vlsm).grid(row=0, column=5, padx=4)
        ttk.Button(base, text="Guardar", command=self._guardar_vlsm).grid(row=0, column=6, padx=4)
        ttk.Button(base, text="CSV", command=self._exportar_vlsm_csv).grid(row=0, column=7, padx=4)
        ttk.Button(base, text="PDF", command=self._exportar_vlsm_pdf).grid(row=0, column=8, padx=4)
        ttk.Button(base, text="XLSX", command=self._exportar_vlsm_xlsx).grid(row=0, column=9, padx=4)
        ttk.Button(base, text="Ver hosts", command=self._ver_hosts_vlsm).grid(row=0, column=10, padx=4)

        req = ttk.LabelFrame(tab, text="Requerimientos", padding=12)
        req.pack(fill=tk.X, pady=8)
        ttk.Label(req, text="Nombre:").grid(row=0, column=0, sticky=tk.W)
        self.vlsm_nombre_entry = ttk.Entry(req, width=22)
        self.vlsm_nombre_entry.grid(row=0, column=1, padx=8, pady=4, sticky=tk.W)
        ttk.Label(req, text="Hosts:").grid(row=0, column=2, sticky=tk.W)
        self.vlsm_hosts_entry = ttk.Entry(req, width=10)
        self.vlsm_hosts_entry.grid(row=0, column=3, padx=8, pady=4, sticky=tk.W)
        ttk.Button(req, text="Agregar", command=self._agregar_requerimiento).grid(row=0, column=4, padx=8)
        ttk.Button(req, text="Quitar", command=self._quitar_requerimiento).grid(row=0, column=5, padx=4)
        ttk.Button(req, text="Vaciar", command=self._vaciar_requerimientos).grid(row=0, column=6, padx=4)

        self.vlsm_req_tree = ttk.Treeview(req, columns=("nombre", "hosts"), show="headings", height=5)
        self.vlsm_req_tree.heading("nombre", text="Subred")
        self.vlsm_req_tree.heading("hosts", text="Hosts")
        self.vlsm_req_tree.column("nombre", width=240)
        self.vlsm_req_tree.column("hosts", width=80, anchor=tk.E)
        self.vlsm_req_tree.grid(row=1, column=0, columnspan=7, sticky=tk.EW, pady=(8, 0))
        req.grid_columnconfigure(6, weight=1)

        res = ttk.LabelFrame(tab, text="Resultados", padding=12)
        res.pack(fill=tk.BOTH, expand=True, pady=8)
        self.vlsm_result_tree = ttk.Treeview(
            res,
            columns=("nombre", "red", "prefijo", "rango", "hosts_req", "hosts_disp", "util", "estado"),
            show="headings",
            height=8,
        )
        for col, text, width in [
            ("nombre", "Subred", 160),
            ("red", "Red", 140),
            ("prefijo", "Prefijo", 80),
            ("rango", "Rango hosts", 200),
            ("hosts_req", "Hosts req.", 90),
            ("hosts_disp", "Hosts disp.", 90),
            ("util", "Utilizacion", 90),
            ("estado", "Estado", 180),
        ]:
            self.vlsm_result_tree.heading(col, text=text)
            self.vlsm_result_tree.column(col, width=width, anchor=tk.W)
        self.vlsm_result_tree.pack(fill=tk.BOTH, expand=True)
        self.vlsm_output = ""

    def _build_tab_fijas(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="Subredes fijas")

        base = ttk.LabelFrame(tab, text="Configuracion", padding=12)
        base.pack(fill=tk.X)
        ttk.Label(base, text="Red base (ej: 192.168.1.0/24):").grid(row=0, column=0, sticky=tk.W)
        self.fijas_base_entry = ttk.Entry(base, width=38)
        self.fijas_base_entry.grid(row=0, column=1, padx=8, pady=4, sticky=tk.W)
        ttk.Label(base, text="Numero de subredes:").grid(row=0, column=2, sticky=tk.W)
        self.fijas_num_entry = ttk.Entry(base, width=10)
        self.fijas_num_entry.grid(row=0, column=3, padx=8, pady=4, sticky=tk.W)
        ttk.Button(base, text="Calcular", command=self._calcular_fijas).grid(row=0, column=4, padx=8)
        ttk.Button(base, text="Limpiar", command=self._limpiar_fijas).grid(row=0, column=5, padx=4)
        ttk.Button(base, text="Guardar", command=self._guardar_fijas).grid(row=0, column=6, padx=4)
        ttk.Button(base, text="CSV", command=self._exportar_fijas_csv).grid(row=0, column=7, padx=4)
        ttk.Button(base, text="PDF", command=self._exportar_fijas_pdf).grid(row=0, column=8, padx=4)
        ttk.Button(base, text="XLSX", command=self._exportar_fijas_xlsx).grid(row=0, column=9, padx=4)
        ttk.Button(base, text="Ver hosts", command=self._ver_hosts_fijas).grid(row=0, column=10, padx=4)

        res = ttk.LabelFrame(tab, text="Resultados", padding=12)
        res.pack(fill=tk.BOTH, expand=True, pady=8)
        self.fijas_result_tree = ttk.Treeview(
            res,
            columns=("numero", "red", "prefijo", "mascara", "hosts", "rango"),
            show="headings",
            height=10,
        )
        for col, text, width in [
            ("numero", "#", 50),
            ("red", "Red", 140),
            ("prefijo", "Prefijo", 80),
            ("mascara", "Mascara", 140),
            ("hosts", "Hosts", 80),
            ("rango", "Rango", 260),
        ]:
            self.fijas_result_tree.heading(col, text=text)
            self.fijas_result_tree.column(col, width=width, anchor=tk.W)
        self.fijas_result_tree.pack(fill=tk.BOTH, expand=True)
        self.fijas_output = ""

    def _build_tab_binario(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="Binario / Decimal")

        form = ttk.LabelFrame(tab, text="Conversion", padding=12)
        form.pack(fill=tk.X)
        ttk.Label(form, text="Entrada (IP o mascara):").grid(row=0, column=0, sticky=tk.W)
        self.bin_entry = ttk.Entry(form, width=50)
        self.bin_entry.grid(row=0, column=1, padx=8, pady=4, sticky=tk.W)
        ttk.Button(form, text="Convertir", command=self._convertir_binario).grid(row=0, column=2, padx=8)
        ttk.Button(form, text="Limpiar", command=self._limpiar_binario).grid(row=0, column=3, padx=4)

        res = ttk.LabelFrame(tab, text="Resultado", padding=12)
        res.pack(fill=tk.BOTH, expand=True, pady=8)
        self.bin_output = ScrolledText(res, height=16, font=("Consolas", 10))
        self.bin_output.pack(fill=tk.BOTH, expand=True)

    def _build_tab_acerca(self):
        tab = ttk.Frame(self.notebook, padding=18)
        self.notebook.add(tab, text="Acerca de")
        texto = (
            "Aplicacion de validacion y analisis de direcciones IP.\n"
            "Incluye calculo de subredes (VLSM y tamanio fijo) y conversion binario/decimal.\n"
            "Diseñada para uso rapido en campo.\n"
        )
        ttk.Label(tab, text=texto, justify=tk.LEFT).pack(anchor=tk.W)

    def _analizar_ip(self):
        entrada = self.ip_entry.get().strip()
        if not entrada:
            messagebox.showwarning("Entrada requerida", "Ingresa una direccion IP.")
            return
        ip_str, mask_str = parsear_entrada(entrada)
        if not mask_str:
            mask_str = self.mask_entry.get().strip() or "/24"
        ip = validar_ip(ip_str)
        if not ip:
            messagebox.showerror("IP invalida", f"La IP '{ip_str}' no es valida.")
            return
        prefix = validar_mascara(mask_str)
        if prefix is None:
            messagebox.showerror("Mascara invalida", f"La mascara '{mask_str}' no es valida.")
            return
        datos, red = analizar(ip, prefix)
        texto = formatear_resultado_analisis(datos, red)
        self.analysis_output.delete("1.0", tk.END)
        self.analysis_output.insert(tk.END, texto)
        self.analysis_data = datos
        self._set_status("Analisis completado.")

    def _limpiar_analisis(self):
        self.ip_entry.delete(0, tk.END)
        self.mask_entry.delete(0, tk.END)
        self.mask_entry.insert(0, "/24")
        self.analysis_output.delete("1.0", tk.END)
        self.analysis_data = None
        self._set_status("Formulario limpiado.")

    def _guardar_analisis(self):
        texto = self.analysis_output.get("1.0", tk.END).strip()
        if not texto:
            messagebox.showinfo("Sin datos", "No hay resultados para guardar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Guardar analisis",
            defaultextension=".txt",
            initialfile=f"analisis_ip_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            filetypes=[("Texto", "*.txt")],
        )
        if not filename:
            return
        with open(filename, "w", encoding="utf-8") as f:
            f.write(texto + "\n")
        self._set_status(f"Analisis guardado en {filename}")

    def _exportar_analisis_csv(self):
        if not self.analysis_data:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar analisis CSV",
            defaultextension=".csv",
            initialfile=f"analisis_ip_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            filetypes=[("CSV", "*.csv")],
        )
        if not filename:
            return
        exportar_dict_csv(self.analysis_data, filename)
        self._set_status(f"CSV guardado en {filename}")

    def _exportar_analisis_pdf(self):
        texto = self.analysis_output.get("1.0", tk.END).strip()
        if not texto:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar analisis PDF",
            defaultextension=".pdf",
            initialfile=f"analisis_ip_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            filetypes=[("PDF", "*.pdf")],
        )
        if not filename:
            return
        ok, error = exportar_texto_pdf(texto, filename, titulo="Analisis IP")
        if not ok:
            messagebox.showerror("PDF no disponible", error)
            return
        self._set_status(f"PDF guardado en {filename}")

    def _exportar_analisis_xlsx(self):
        if not self.analysis_data:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar analisis Excel",
            defaultextension=".xlsx",
            initialfile=f"analisis_ip_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
            filetypes=[("Excel", "*.xlsx")],
        )
        if not filename:
            return
        ok, error = exportar_excel_analisis(self.analysis_data, filename)
        if not ok:
            messagebox.showerror("Excel no disponible", error)
            return
        self._set_status(f"Excel guardado en {filename}")

    def _agregar_requerimiento(self):
        nombre = self.vlsm_nombre_entry.get().strip()
        hosts_str = self.vlsm_hosts_entry.get().strip()
        if not nombre:
            messagebox.showwarning("Dato requerido", "Ingresa un nombre de subred.")
            return
        try:
            hosts = int(hosts_str)
            if hosts < 1:
                raise ValueError
        except ValueError:
            messagebox.showerror("Hosts invalidos", "Ingresa un numero de hosts valido.")
            return
        self.vlsm_req_tree.insert("", tk.END, values=(nombre, hosts))
        self.vlsm_nombre_entry.delete(0, tk.END)
        self.vlsm_hosts_entry.delete(0, tk.END)
        self._set_status("Requerimiento agregado.")

    def _quitar_requerimiento(self):
        selected = self.vlsm_req_tree.selection()
        if not selected:
            return
        for item in selected:
            self.vlsm_req_tree.delete(item)
        self._set_status("Requerimiento eliminado.")

    def _vaciar_requerimientos(self):
        for item in self.vlsm_req_tree.get_children():
            self.vlsm_req_tree.delete(item)
        self._set_status("Lista de requerimientos vaciada.")

    def _calcular_vlsm(self):
        base = self.vlsm_base_entry.get().strip()
        if not base:
            messagebox.showwarning("Entrada requerida", "Ingresa una red base.")
            return
        ip_str, mask_str = parsear_entrada(base)
        if not mask_str:
            mask_str = self.vlsm_mask_entry.get().strip()
            if not mask_str:
                messagebox.showwarning("Prefijo requerido", "Incluye el prefijo CIDR en la red base.")
                return
        ip = validar_ip(ip_str)
        if not ip:
            messagebox.showerror("IP invalida", f"La IP '{ip_str}' no es valida.")
            return
        prefix = validar_mascara(mask_str)
        if prefix is None:
            messagebox.showerror("Mascara invalida", f"La mascara '{mask_str}' no es valida.")
            return
        try:
            red_base = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo crear la red base: {e}")
            return
        requerimientos = []
        for item in self.vlsm_req_tree.get_children():
            nombre, hosts = self.vlsm_req_tree.item(item, "values")
            requerimientos.append((nombre, int(hosts)))
        if not requerimientos:
            messagebox.showinfo("Sin requerimientos", "Agrega al menos un requerimiento.")
            return
        subredes = calcular_subredes_vlsm(red_base, requerimientos)
        for item in self.vlsm_result_tree.get_children():
            self.vlsm_result_tree.delete(item)
        for subred in subredes:
            if "error" in subred:
                self.vlsm_result_tree.insert(
                    "", tk.END, values=(subred["nombre"], "-", "-", "-", "-", "-", "-", subred["error"])
                )
            else:
                self.vlsm_result_tree.insert(
                    "",
                    tk.END,
                    values=(
                        subred["nombre"],
                        subred["red"],
                        subred["prefijo"],
                        subred["rango_hosts"],
                        subred["hosts_requeridos"],
                        subred["hosts_disponibles"],
                        subred["utilizacion"],
                        "OK",
                    ),
                )
        self.vlsm_output = formatear_vlsm_resumen(subredes, red_base)
        self.vlsm_data = subredes
        self._set_status("Calculo VLSM completado.")

    def _limpiar_vlsm(self):
        self.vlsm_base_entry.delete(0, tk.END)
        self.vlsm_mask_entry.delete(0, tk.END)
        self.vlsm_mask_entry.insert(0, "/24")
        self._vaciar_requerimientos()
        for item in self.vlsm_result_tree.get_children():
            self.vlsm_result_tree.delete(item)
        self.vlsm_output = ""
        self.vlsm_data = None
        self._set_status("VLSM limpiado.")

    def _guardar_vlsm(self):
        if not self.vlsm_output:
            messagebox.showinfo("Sin datos", "No hay resultados para guardar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Guardar VLSM",
            defaultextension=".txt",
            initialfile=f"vlsm_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            filetypes=[("Texto", "*.txt")],
        )
        if not filename:
            return
        with open(filename, "w", encoding="utf-8") as f:
            f.write(self.vlsm_output)
        self._set_status(f"VLSM guardado en {filename}")

    def _exportar_vlsm_csv(self):
        if not self.vlsm_data:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar VLSM CSV",
            defaultextension=".csv",
            initialfile=f"vlsm_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            filetypes=[("CSV", "*.csv")],
        )
        if not filename:
            return
        exportar_vlsm_csv(self.vlsm_data, filename)
        self._set_status(f"CSV guardado en {filename}")

    def _exportar_vlsm_pdf(self):
        if not self.vlsm_output:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar VLSM PDF",
            defaultextension=".pdf",
            initialfile=f"vlsm_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            filetypes=[("PDF", "*.pdf")],
        )
        if not filename:
            return
        ok, error = exportar_texto_pdf(self.vlsm_output, filename, titulo="Calculo VLSM")
        if not ok:
            messagebox.showerror("PDF no disponible", error)
            return
        self._set_status(f"PDF guardado en {filename}")

    def _exportar_vlsm_xlsx(self):
        if not self.vlsm_data:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar VLSM Excel",
            defaultextension=".xlsx",
            initialfile=f"vlsm_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
            filetypes=[("Excel", "*.xlsx")],
        )
        if not filename:
            return
        ok, error = exportar_excel_subredes(self.vlsm_data, filename, titulo="Calculo VLSM", incluir_hosts=True)
        if not ok:
            messagebox.showerror("Excel no disponible", error)
            return
        self._set_status(f"Excel guardado en {filename}")

    def _calcular_fijas(self):
        base = self.fijas_base_entry.get().strip()
        num_str = self.fijas_num_entry.get().strip()
        if not base:
            messagebox.showwarning("Entrada requerida", "Ingresa una red base.")
            return
        ip_str, mask_str = parsear_entrada(base)
        if not mask_str:
            messagebox.showwarning("Prefijo requerido", "Incluye el prefijo CIDR en la red base.")
            return
        ip = validar_ip(ip_str)
        if not ip:
            messagebox.showerror("IP invalida", f"La IP '{ip_str}' no es valida.")
            return
        prefix = validar_mascara(mask_str)
        if prefix is None:
            messagebox.showerror("Mascara invalida", f"La mascara '{mask_str}' no es valida.")
            return
        try:
            red_base = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo crear la red base: {e}")
            return
        try:
            num_subredes = int(num_str)
            if num_subredes < 2:
                raise ValueError
        except ValueError:
            messagebox.showerror("Numero invalido", "Ingresa un numero de subredes valido (>=2).")
            return
        subredes = calcular_subredes_fijas(red_base, num_subredes)
        if subredes is None:
            messagebox.showerror(
                "No es posible",
                f"No se pueden crear {num_subredes} subredes en {red_base}.",
            )
            return
        for item in self.fijas_result_tree.get_children():
            self.fijas_result_tree.delete(item)
        for subred in subredes:
            self.fijas_result_tree.insert(
                "",
                tk.END,
                values=(
                    subred["numero"],
                    subred["red"],
                    subred["prefijo"],
                    subred["mascara"],
                    subred["hosts_disponibles"],
                    subred["rango"],
                ),
            )
        self.fijas_output = formatear_subredes_fijas(subredes, red_base)
        self.fijas_data = subredes
        self._set_status("Calculo de subredes fijas completado.")

    def _limpiar_fijas(self):
        self.fijas_base_entry.delete(0, tk.END)
        self.fijas_num_entry.delete(0, tk.END)
        for item in self.fijas_result_tree.get_children():
            self.fijas_result_tree.delete(item)
        self.fijas_output = ""
        self.fijas_data = None
        self._set_status("Subredes fijas limpiado.")

    def _guardar_fijas(self):
        if not self.fijas_output:
            messagebox.showinfo("Sin datos", "No hay resultados para guardar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Guardar subredes",
            defaultextension=".txt",
            initialfile=f"subredes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            filetypes=[("Texto", "*.txt")],
        )
        if not filename:
            return
        with open(filename, "w", encoding="utf-8") as f:
            f.write(self.fijas_output)
        self._set_status(f"Subredes guardadas en {filename}")

    def _exportar_fijas_csv(self):
        if not self.fijas_data:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar subredes CSV",
            defaultextension=".csv",
            initialfile=f"subredes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            filetypes=[("CSV", "*.csv")],
        )
        if not filename:
            return
        exportar_fijas_csv(self.fijas_data, filename)
        self._set_status(f"CSV guardado en {filename}")

    def _exportar_fijas_pdf(self):
        if not self.fijas_output:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar subredes PDF",
            defaultextension=".pdf",
            initialfile=f"subredes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            filetypes=[("PDF", "*.pdf")],
        )
        if not filename:
            return
        ok, error = exportar_texto_pdf(self.fijas_output, filename, titulo="Calculo de subredes")
        if not ok:
            messagebox.showerror("PDF no disponible", error)
            return
        self._set_status(f"PDF guardado en {filename}")

    def _exportar_fijas_xlsx(self):
        if not self.fijas_data:
            messagebox.showinfo("Sin datos", "No hay resultados para exportar.")
            return
        filename = filedialog.asksaveasfilename(
            title="Exportar subredes Excel",
            defaultextension=".xlsx",
            initialfile=f"subredes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
            filetypes=[("Excel", "*.xlsx")],
        )
        if not filename:
            return
        ok, error = exportar_excel_subredes(
            self.fijas_data,
            filename,
            titulo="Calculo de subredes",
            incluir_hosts=True,
        )
        if not ok:
            messagebox.showerror("Excel no disponible", error)
            return
        self._set_status(f"Excel guardado en {filename}")

    def _ver_hosts_vlsm(self):
        if not self.vlsm_data:
            messagebox.showinfo("Sin datos", "No hay subredes para mostrar.")
            return
        self._mostrar_hosts("Hosts VLSM", self.vlsm_data)

    def _ver_hosts_fijas(self):
        if not self.fijas_data:
            messagebox.showinfo("Sin datos", "No hay subredes para mostrar.")
            return
        self._mostrar_hosts("Hosts subredes fijas", self.fijas_data)

    def _mostrar_hosts(self, titulo, subredes):
        ventana = tk.Toplevel(self)
        ventana.title(titulo)
        ventana.geometry("820x620")
        texto = ScrolledText(ventana, height=30, font=("Consolas", 10))
        texto.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        lineas = []
        for subred in subredes:
            if "error" in subred:
                lineas.append(f"{subred.get('nombre', 'Subred')}: {subred['error']}")
                lineas.append("")
                continue
            nombre = subred.get("nombre") or f"Subred #{subred.get('numero', '')}".strip()
            lineas.append(f"{nombre} ({subred['red']}{subred['prefijo']})")
            try:
                net = ipaddress.IPv4Network(f"{subred['red']}/{subred['prefijo'][1:]}", strict=False)
                for tipo, direccion in generar_lista_direcciones(net):
                    lineas.append(f"  {tipo}: {direccion}")
            except Exception as e:
                lineas.append(f"  Error: {e}")
            lineas.append("")
        texto.insert(tk.END, "\n".join(lineas))
        texto.configure(state="disabled")

    def _convertir_binario(self):
        entrada = self.bin_entry.get().strip()
        if not entrada:
            messagebox.showwarning("Entrada requerida", "Ingresa una IP o mascara.")
            return
        formato = detectar_formato(entrada)
        salida = []
        if formato == "binario":
            resultado = convertir_binario_a_decimal(entrada)
            if not resultado:
                messagebox.showerror("Entrada invalida", "El binario no es valido (32 bits).")
                return
            salida.extend(
                [
                    "Formato de entrada: BINARIO",
                    f"Entrada: {entrada}",
                    "",
                    "Formato de salida: DECIMAL",
                    f"Resultado: {resultado}",
                    f"Binario (ref): {convertir_decimal_a_binario(resultado)}",
                ]
            )
        elif formato == "decimal":
            resultado = convertir_decimal_a_binario(entrada)
            if not resultado:
                messagebox.showerror("Entrada invalida", "La IP decimal no es valida.")
                return
            binario_sin_puntos = resultado.replace(".", "")
            salida.extend(
                [
                    "Formato de entrada: DECIMAL",
                    f"Entrada: {entrada}",
                    "",
                    "Formato de salida: BINARIO",
                    f"Resultado: {resultado}",
                    f"Binario (sin puntos): {binario_sin_puntos}",
                    "",
                    "Desglose por octetos:",
                ]
            )
            octetos_dec = entrada.split(".")
            octetos_bin = resultado.split(".")
            for i, (dec, binario) in enumerate(zip(octetos_dec, octetos_bin), 1):
                salida.append(f"  Octeto {i}: {dec:>3} = {binario} ({int(binario, 2)})")
        else:
            messagebox.showerror("Formato no reconocido", "No se pudo detectar el formato.")
            return
        self.bin_output.delete("1.0", tk.END)
        self.bin_output.insert(tk.END, "\n".join(salida) + "\n")
        self._set_status("Conversion completada.")

    def _limpiar_binario(self):
        self.bin_entry.delete(0, tk.END)
        self.bin_output.delete("1.0", tk.END)
        self._set_status("Conversion limpiada.")


if __name__ == "__main__":
    app = ValidadorIPApp()
    app.mainloop()
