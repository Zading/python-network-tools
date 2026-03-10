# DNS Resolver UDP

Un resolver DNS simple implementado en Python que construye y parsea paquetes DNS manualmente usando sockets UDP, sin depender de librerías externas.

## 📋 Descripción

Este proyecto implementa un cliente DNS básico que permite resolver nombres de dominio a direcciones IPv4 usando el protocolo DNS sobre UDP. El código construye los paquetes DNS desde cero y parsea las respuestas manualmente, lo que lo hace ideal para aprender cómo funciona el protocolo DNS a bajo nivel.

## ✨ Características

- ✅ Resolución DNS de tipo A (IPv4)
- ✅ Validación de dominios
- ✅ Manejo de compresión DNS (RFC 1035)
- ✅ Detección y reporte de errores DNS
- ✅ Timeout configurable
- ✅ Soporte para diferentes servidores DNS
- ✅ Código documentado y comentado
- ✅ Manejo robusto de errores

## 🚀 Requisitos

- Python 3.6 o superior
- No se requieren librerías externas (solo módulos estándar de Python)

## 📦 Instalación

No requiere instalación. Solo clona o descarga el proyecto y ejecuta el script.

```bash
cd DNS_resolver
python dns_resolver_udp.py
```

## 💻 Uso

### Uso Interactivo

Ejecuta el script directamente:

```bash
python dns_resolver_udp.py
```

El programa te pedirá:
1. El dominio a resolver
2. El servidor DNS a usar (opcional, por defecto usa 8.8.8.8 de Google)

**Ejemplo:**
```
=== DNS Resolver UDP ===
Resuelve nombres de dominio a direcciones IP

Dominio a resolver: google.com
Servidor DNS (Enter para usar 8.8.8.8): 

Resolviendo google.com usando 8.8.8.8...

✓ IP(s) encontradas para google.com:
   • 142.250.191.14
```

### Uso como Módulo

Puedes importar y usar las funciones en tu propio código:

```python
from dns_resolver_udp import resolve_dns

# Resolver un dominio con servidor por defecto
ips = resolve_dns("example.com")
if ips:
    for ip in ips:
        print(ip)

# Especificar servidor DNS personalizado
ips = resolve_dns("example.com", server="1.1.1.1")  # Cloudflare DNS

# Especificar timeout personalizado
ips = resolve_dns("example.com", server="8.8.8.8", timeout=5)
```

## 🔧 Funciones Principales

### `resolve_dns(domain, server="8.8.8.8", timeout=3, port=53)`

Función principal para resolver un dominio.

**Parámetros:**
- `domain` (str): Dominio a resolver (ej: "google.com")
- `server` (str): Servidor DNS a usar (default: "8.8.8.8")
- `timeout` (int): Timeout en segundos (default: 3)
- `port` (int): Puerto DNS (default: 53)

**Retorna:**
- `list`: Lista de direcciones IP encontradas, o `None` si hay error

**Ejemplo:**
```python
ips = resolve_dns("github.com")
# Retorna: ['140.82.121.3']
```

### `build_dns_query(domain, qtype=1)`

Construye un paquete de consulta DNS.

**Parámetros:**
- `domain` (str): Dominio a consultar
- `qtype` (int): Tipo de consulta (1=A, 28=AAAA, etc.)

**Retorna:**
- `tuple`: (transaction_id, packet_bytes)

### `parse_dns_response(data, transaction_id)`

Parsea una respuesta DNS y extrae las direcciones IP.

**Parámetros:**
- `data` (bytes): Datos de la respuesta DNS
- `transaction_id` (int): ID de transacción esperado

**Retorna:**
- `list`: Lista de direcciones IP, o `None` si hay error

## 📚 Cómo Funciona

### 1. Construcción de la Consulta DNS

El programa construye un paquete DNS siguiendo el formato RFC 1035:

```
+---------------------+
|        Header       | 12 bytes
+---------------------+
|      Question       | Variable
+---------------------+
```

**Header DNS:**
- Transaction ID (2 bytes): Identificador aleatorio
- Flags (2 bytes): Indicadores de la consulta
- QDCOUNT (2 bytes): Número de preguntas
- ANCOUNT, NSCOUNT, ARCOUNT (2 bytes cada uno): Contadores

**Question:**
- QNAME: Nombre del dominio en formato DNS
- QTYPE: Tipo de consulta (1 = A)
- QCLASS: Clase (1 = IN - Internet)

### 2. Envío y Recepción

El paquete se envía por UDP al servidor DNS en el puerto 53.

### 3. Parsing de la Respuesta

La respuesta se parsea verificando:
- ID de transacción
- Códigos de error DNS
- Compresión de nombres (RFC 1035)
- Extracción de direcciones IP tipo A

## 🛠️ Servidores DNS Recomendados

- **Google DNS**: `8.8.8.8` o `8.8.4.4`
- **Cloudflare DNS**: `1.1.1.1` o `1.0.0.1`
- **OpenDNS**: `208.67.222.222` o `208.67.220.220`
- **Quad9**: `9.9.9.9`

## ⚠️ Limitaciones

- Solo resuelve registros tipo A (IPv4)
- No soporta registros AAAA (IPv6)
- No soporta otros tipos de registros (MX, TXT, CNAME, etc.)
- Tamaño máximo de respuesta: 512 bytes (UDP estándar)
- No implementa retransmisión automática
- No soporta consultas recursivas complejas

## 🐛 Manejo de Errores

El programa detecta y reporta varios tipos de errores:

- **Errores DNS**: Códigos de error del protocolo DNS
  - Format Error
  - Server Failure
  - Name Error (NXDOMAIN)
  - Not Implemented
  - Refused

- **Errores de Red**:
  - Timeout del servidor DNS
  - Errores de socket
  - Respuestas de servidores incorrectos

- **Errores de Validación**:
  - Dominios inválidos
  - Dominios demasiado largos
  - Partes de dominio inválidas

## 📖 Referencias

- [RFC 1035 - Domain Names - Implementation and Specification](https://tools.ietf.org/html/rfc1035)
- [RFC 1034 - Domain Names - Concepts and Facilities](https://tools.ietf.org/html/rfc1034)

## 🔍 Ejemplos de Uso

### Ejemplo 1: Resolver múltiples dominios

```python
from dns_resolver_udp import resolve_dns

dominios = ["google.com", "github.com", "stackoverflow.com"]

for dominio in dominios:
    ips = resolve_dns(dominio)
    if ips:
        print(f"{dominio}: {', '.join(ips)}")
    else:
        print(f"{dominio}: No se pudo resolver")
```

### Ejemplo 2: Comparar servidores DNS

```python
from dns_resolver_udp import resolve_dns

dominio = "example.com"
servidores = ["8.8.8.8", "1.1.1.1", "208.67.222.222"]

for server in servidores:
    ips = resolve_dns(dominio, server=server)
    print(f"{server}: {ips}")
```

### Ejemplo 3: Verificar disponibilidad de dominio

```python
from dns_resolver_udp import resolve_dns

def dominio_existe(dominio):
    ips = resolve_dns(dominio)
    return ips is not None and len(ips) > 0

# Uso
if dominio_existe("google.com"):
    print("El dominio existe")
else:
    print("El dominio no existe o no se pudo resolver")
```

## 📝 Notas Técnicas

### Compresión DNS

El protocolo DNS permite comprimir nombres usando punteros. Si los dos bits más altos de un byte son `11` (0xC0), los siguientes 14 bits apuntan a otra ubicación en el paquete donde está el nombre completo.

### Tamaño de Paquetes

Los paquetes DNS sobre UDP están limitados a 512 bytes. Si una respuesta es más grande, el servidor marca el bit TC (Truncated) y el cliente debería usar TCP (no implementado en este código).

### Transaction ID

Cada consulta tiene un ID aleatorio que permite asociar la respuesta con la consulta correspondiente, especialmente útil cuando hay múltiples consultas simultáneas.

## 🤝 Contribuciones

Las mejoras son bienvenidas. Algunas ideas:

- Soporte para registros AAAA (IPv6)
- Soporte para otros tipos de registros (MX, TXT, CNAME, etc.)
- Implementación de TCP para respuestas grandes
- Caché DNS local
- Consultas recursivas más robustas
- Soporte para DNSSEC

## 📄 Licencia

Este proyecto es de código abierto y está disponible para uso educativo y personal.

## 👤 Autor

Curso Python Cursor
Zading Iván Ramos Salazar

---

**Nota**: Este es un proyecto educativo. Para uso en producción, considera usar librerías DNS más robustas como `dnspython`.









