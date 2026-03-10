# 🔒 Port Scanner PRO - Pentesting Edition

Una herramienta avanzada de escaneo de puertos orientada a ingenieros en redes y pentesters. Proporciona capacidades completas de escaneo TCP/UDP, detección de servicios, banner grabbing, OS fingerprinting y exportación de resultados en múltiples formatos.

## ✨ Características

### Escaneo de Puertos
- **TCP Connect Scan**: Escaneo estándar TCP (compatible con todos los sistemas)
- **TCP SYN Scan**: Escaneo stealth (requiere permisos root en Linux/Mac)
- **UDP Scan**: Escaneo de puertos UDP con payloads específicos por protocolo
- **Escaneo combinado**: TCP + UDP simultáneamente
- **Escaneo multi-threaded**: Escaneo paralelo con control de threads

### Opciones de Escaneo
- **Top 100 puertos**: Escaneo rápido de los puertos más comunes
- **Rango personalizado**: Define tu propio rango de puertos
- **Escaneo completo**: Todos los puertos (1-65535) - modo exhaustivo

### Timing Templates
- **Paranoid**: 5.0s delay - Máxima evasión de detección
- **Sneaky**: 2.0s delay - Evasión moderada
- **Polite**: 0.4s delay - Escaneo moderado
- **Normal**: 0.1s delay - Velocidad estándar (default)
- **Aggressive**: 0.01s delay - Escaneo rápido
- **Insane**: 0.0s delay - Máxima velocidad

### Banner Grabbing
- **Banner grabbing avanzado**: Protocolos específicos para diferentes servicios
- **Soporte para múltiples protocolos**: FTP, SSH, SMTP, HTTP, HTTPS, MySQL, PostgreSQL, etc.
- **Extracción de información**: Headers HTTP, versiones SSL/TLS, banners de servicios

### Detección y Análisis
- **Detección de servicios**: Identificación automática de servicios comunes
- **OS Fingerprinting**: Detección de sistema operativo basada en TTL y puertos abiertos
- **Detección de vulnerabilidades**: Lista de vulnerabilidades conocidas por puerto/servicio
- **Host Discovery**: Verificación de host activo mediante ping
- **Resolución DNS**: Resolución automática de hostnames a IPs
- **MAC Address**: Obtención de dirección MAC (solo redes locales)

### Exportación de Resultados
- **CSV**: Formato tabular para análisis en Excel/Google Sheets
- **JSON**: Formato estructurado para procesamiento automatizado
- **XML**: Formato compatible con Nmap para integración con otras herramientas
- **HTML**: Reporte visual profesional con formato oscuro

### Información Detallada
- **Latencia**: Medición de tiempo de respuesta por puerto
- **Estado de puertos**: Open, Closed, Filtered
- **Vulnerabilidades**: Lista de vulnerabilidades conocidas asociadas
- **Banners completos**: Información detallada de servicios

## 📋 Requisitos

- **Python 3.6+**: Versión mínima requerida
- **Sistema Operativo**: Windows, Linux, macOS
- **Permisos**: 
  - Usuario normal: TCP Connect y UDP scan funcionan
  - Root/Administrador: Requerido para TCP SYN scan en Linux/Mac
- **Librerías estándar**: No requiere instalación de paquetes externos

### Librerías Utilizadas
- `socket` - Comunicación de red
- `threading` (ThreadPoolExecutor) - Escaneo paralelo
- `json`, `csv`, `xml` - Exportación de datos
- `subprocess` - Comandos del sistema (ping, arp)
- `platform` - Detección de sistema operativo
- `time`, `datetime` - Control de tiempo y timestamps
- `ssl` - Análisis SSL/TLS (opcional)

## 🚀 Instalación

No requiere instalación. Solo clona o descarga el archivo y ejecútalo:

```bash
# Clonar o descargar el archivo
git clone <repository-url>
cd Scanner_pro

# Ejecutar directamente
python pro_port_scanner.py
```

O en sistemas Unix/Linux:

```bash
chmod +x pro_port_scanner.py
./pro_port_scanner.py
```

## 📖 Uso

### Ejecución Básica

```bash
python pro_port_scanner.py
```

### Flujo de Uso

1. **Ingresar objetivo**: IP o dominio a escanear
2. **Host Discovery**: Verificación de que el host esté activo
3. **Seleccionar puertos**: Top 100, rango personalizado, o todos
4. **Modo de escaneo**: TCP Connect, TCP SYN, UDP, o ambos
5. **Configurar timing**: Velocidad del escaneo
6. **Configurar threads**: Número de conexiones paralelas
7. **Banner grabbing**: Activar/desactivar obtención de banners
8. **Timeout**: Tiempo de espera por puerto
9. **Exportar resultados**: Guardar en CSV, JSON, XML, HTML

### Ejemplo de Uso Interactivo

```
======================================================================
  🔒 PORT SCANNER PRO - Pentesting Edition
======================================================================

🎯 IP o dominio objetivo: scanme.nmap.org
🔍 Resolviendo 'scanme.nmap.org'...
✓ scanme.nmap.org -> 45.33.32.156

🔍 Verificando que el host esté activo...
✓ Host activo

📋 Opciones de escaneo:
  1. Puertos comunes (Top 100)
  2. Rango personalizado
  3. Todos los puertos (1-65535) - MUY LENTO

Selecciona opción (1-3): 1
✓ Escaneando top 100 puertos...

🔧 Modo de escaneo:
  1. TCP Connect (estándar)
  2. TCP SYN (stealth - requiere root en Linux)
  3. UDP
  4. Ambos (TCP + UDP)

Selecciona modo (1-4): 1

⏱️  Timing template:
  paranoid: 5.0s delay
  sneaky: 2.0s delay
  polite: 0.4s delay
  normal: 0.1s delay
  aggressive: 0.01s delay
  insane: 0.0s delay

Selecciona timing (normal): normal

🧵 Número de threads (100 recomendado): 100

📢 ¿Obtener banners? (s/n): s

⏰ Timeout por puerto en segundos (1.0): 1.0

======================================================================
🚀 Iniciando escaneo...
======================================================================

✓ 22/TCP OPEN - SSH
  Banner: SSH-2.0-OpenSSH_7.4
✓ 80/TCP OPEN - HTTP
  Banner: Server: nginx/1.18.0
✓ 9929/TCP OPEN - unknown

======================================================================
📊 RESUMEN DEL ESCANEO
======================================================================
Objetivo: scanme.nmap.org (45.33.32.156)
Puertos escaneados: 100
Puertos abiertos: 3
Tiempo total: 12.45s
Velocidad: 8.0 puertos/segundo
Sistema operativo detectado: Linux/Unix (75% confidence)

🔓 PUERTOS ABIERTOS:
----------------------------------------------------------------------
    22/TCP - SSH                  - Latency: 45.23ms
    Banner: SSH-2.0-OpenSSH_7.4
    ⚠️  Vulnerabilidades: SSH Weak Keys, SSH Brute Force
   80/TCP - HTTP                  - Latency: 52.10ms
    Banner: Server: nginx/1.18.0
    ⚠️  Vulnerabilidades: HTTP Directory Traversal, HTTP SQL Injection, HTTP XSS
 9929/TCP - unknown               - Latency: 48.75ms

💾 ¿Exportar resultados? (s/n): s

✅ Archivos generados:
  → scan_scanme_nmap_org_20241204_143022.csv
  → scan_scanme_nmap_org_20241204_143022.json
  → scan_scanme_nmap_org_20241204_143022.xml
  → scan_scanme_nmap_org_20241204_143022.html

✅ Escaneo completado.
```

## 📊 Formatos de Exportación

### CSV
Formato tabular con columnas:
- port, protocol, status, service, latency_ms, banner, vulnerabilities

### JSON
Estructura completa con todos los datos del escaneo:
```json
[
  {
    "port": 22,
    "protocol": "TCP",
    "status": "open",
    "service": "SSH",
    "latency_ms": 45.23,
    "banner": "SSH-2.0-OpenSSH_7.4",
    "vulnerabilities": ["SSH Weak Keys", "SSH Brute Force"]
  }
]
```

### XML
Formato compatible con Nmap para integración con otras herramientas de seguridad.

### HTML
Reporte visual profesional con:
- Información del escaneo
- Tabla de puertos abiertos
- Formato oscuro profesional
- Vulnerabilidades destacadas

## 🔍 Servicios Detectados

El escáner reconoce más de 30 servicios comunes:

| Puerto | Servicio | Puerto | Servicio |
|--------|----------|--------|----------|
| 20-21  | FTP      | 443    | HTTPS    |
| 22     | SSH      | 445    | SMB      |
| 23     | Telnet   | 3306   | MySQL    |
| 25     | SMTP     | 3389   | RDP      |
| 53     | DNS      | 5432   | PostgreSQL |
| 80     | HTTP     | 5900   | VNC      |
| 110    | POP3     | 8080   | HTTP-ALT |
| 143    | IMAP     | 8443   | HTTPS-ALT |
| 389    | LDAP     | 27017  | MongoDB  |

Y muchos más...

## ⚠️ Vulnerabilidades Detectadas

El escáner incluye una base de datos de vulnerabilidades conocidas por puerto:

- **FTP (21)**: Anonymous Login, Brute Force
- **SSH (22)**: Weak Keys, Brute Force
- **HTTP (80)**: Directory Traversal, SQL Injection, XSS
- **HTTPS (443)**: SSL/TLS Weak Ciphers, Heartbleed, POODLE
- **SMB (445)**: EternalBlue, Brute Force
- **MySQL (3306)**: Weak Auth, SQL Injection
- **RDP (3389)**: BlueKeep, Brute Force

## 🎯 Casos de Uso

### 1. Auditoría de Seguridad
```bash
# Escanear servidor web para identificar servicios expuestos
python pro_port_scanner.py
# Objetivo: tu-servidor.com
# Modo: TCP Connect
# Puertos: Top 100
```

### 2. Pentesting
```bash
# Escaneo stealth para evitar detección
python pro_port_scanner.py
# Timing: paranoid
# Modo: TCP SYN (requiere root)
```

### 3. Análisis de Red
```bash
# Identificar todos los servicios en un host
python pro_port_scanner.py
# Puertos: Todos (1-65535)
# Banner grabbing: Activado
```

### 4. Documentación de Infraestructura
```bash
# Generar reporte completo de servicios
python pro_port_scanner.py
# Exportar: HTML + JSON
```

## 📚 Estructura del Código

```
pro_port_scanner.py
├── Constantes
│   ├── COMMON_SERVICES: Diccionario de servicios por puerto
│   ├── TOP_100_PORTS: Lista de puertos más comunes
│   ├── TIMING_TEMPLATES: Delays por velocidad de escaneo
│   └── VULNERABILITIES: Vulnerabilidades conocidas
│
├── Funciones de Red
│   ├── resolve_hostname(): Resolución DNS
│   ├── get_mac_address(): Obtención de MAC (redes locales)
│   ├── host_discovery(): Verificación de host activo
│   └── os_fingerprint(): Detección de sistema operativo
│
├── Funciones de Escaneo
│   ├── scan_tcp_connect(): Escaneo TCP estándar
│   ├── scan_tcp_syn(): Escaneo TCP SYN (stealth)
│   ├── scan_udp(): Escaneo UDP
│   └── advanced_banner_grab(): Banner grabbing avanzado
│
├── Funciones de Exportación
│   ├── export_csv(): Exportar a CSV
│   ├── export_json(): Exportar a JSON
│   ├── export_xml(): Exportar a XML (Nmap-like)
│   └── export_html(): Exportar a HTML
│
└── main(): Función principal con interfaz interactiva
```

## 🔧 Configuración Avanzada

### Ajustar Threads
- **Recomendado**: 100 threads para balance entre velocidad y estabilidad
- **Máximo**: 500 threads (limitado en código)
- **Mínimo**: 1 thread (muy lento pero más estable)

### Timeout
- **Rápido**: 0.5s - Para redes locales rápidas
- **Estándar**: 1.0s - Balance entre velocidad y precisión
- **Lento**: 2.0s+ - Para redes lentas o con alta latencia

### Timing Templates
- **Paranoid/Sneaky**: Para evitar detección por IDS/IPS
- **Normal**: Uso general recomendado
- **Aggressive/Insane**: Solo en redes controladas o con permiso explícito

## ⚠️ Consideraciones Legales y Éticas

**IMPORTANTE**: Este software es solo para uso educativo y en sistemas que posees o tienes autorización explícita para escanear.

- ✅ **Uso permitido**:
  - Auditorías de seguridad autorizadas
  - Pruebas en tu propia infraestructura
  - Entornos de laboratorio controlados
  - Sistemas con permiso explícito del propietario

- ❌ **Uso prohibido**:
  - Escanear sistemas sin autorización
  - Actividades ilegales o maliciosas
  - Violación de términos de servicio
  - Acceso no autorizado a sistemas

**El uso indebido de esta herramienta puede ser ilegal y resultar en consecuencias legales.**

## 🐛 Solución de Problemas

### Error: "No se pudo resolver hostname"
- Verifica la conexión a Internet
- Verifica que el hostname sea correcto
- Prueba con la IP directamente

### Error: "El host no responde a ping"
- El host puede tener ping bloqueado (común en servidores)
- Puedes continuar de todos modos (muchos servidores bloquean ICMP pero responden a TCP)

### Escaneo muy lento
- Aumenta el número de threads
- Reduce el timeout
- Usa timing "aggressive" o "insane"
- Limita el rango de puertos

### No se detectan puertos abiertos
- Verifica que el firewall no esté bloqueando
- Prueba con diferentes modos de escaneo
- Aumenta el timeout
- Verifica conectividad de red

### TCP SYN no funciona
- En Linux/Mac requiere permisos root: `sudo python pro_port_scanner.py`
- En Windows funciona igual que TCP Connect
- Si no tienes root, usa TCP Connect (opción 1)

### Banner grabbing no funciona
- Algunos servicios no envían banners
- Firewalls pueden bloquear conexiones
- Aumenta el timeout para servicios lentos

## 🚧 Posibles Mejoras Futuras

### Funcionalidades Pendientes
- [ ] **Implementación real de TCP SYN scan**: Actualmente solo hace fallback a connect
- [ ] **OS Fingerprinting mejorado**: Implementar recolección de TTL values durante el escaneo
- [ ] **Detección de versiones**: Identificación más precisa de versiones de servicios
- [ ] **Scripts NSE-like**: Sistema de scripts personalizables para análisis avanzado
- [ ] **Escaneo de red completa**: Escaneo de múltiples hosts en un rango
- [ ] **Detección de firewalls**: Identificación de firewalls y reglas
- [ ] **Análisis de vulnerabilidades**: Integración con bases de datos CVE
- [ ] **Comparación de escaneos**: Diferencias entre escaneos temporales
- [ ] **Modo no interactivo**: Opciones de línea de comandos para automatización
- [ ] **Proxy support**: Escaneo a través de proxies SOCKS/HTTP
- [ ] **IPv6 support**: Escaneo de direcciones IPv6
- [ ] **Fragmentation**: Escaneo fragmentado para evasión
- [ ] **Idle scan**: Escaneo zombie para mayor stealth
- [ ] **Service detection mejorado**: Pruebas más exhaustivas de servicios
- [ ] **SSL/TLS analysis**: Análisis detallado de certificados y cifrados
- [ ] **Web technology detection**: Detección de frameworks y CMS
- [ ] **Brute force integration**: Integración con herramientas de fuerza bruta
- [ ] **Reporte comparativo**: Comparación entre múltiples escaneos
- [ ] **Dashboard web**: Interfaz web para visualización de resultados
- [ ] **API REST**: API para integración con otras herramientas
- [ ] **Base de datos**: Almacenamiento persistente de resultados
- [ ] **Alertas**: Notificaciones cuando se detectan cambios

### Mejoras Técnicas
- [ ] **Mejor manejo de errores**: Manejo más robusto de excepciones
- [ ] **Logging**: Sistema de logging configurable
- [ ] **Configuración externa**: Archivo de configuración YAML/JSON
- [ ] **Tests unitarios**: Suite de pruebas automatizadas
- [ ] **Documentación API**: Documentación de funciones internas
- [ ] **Optimización de rendimiento**: Mejoras en velocidad de escaneo
- [ ] **Memoria eficiente**: Reducción del uso de memoria en escaneos grandes
- [ ] **Progress bar mejorado**: Barra de progreso más informativa
- [ ] **Resume scan**: Capacidad de reanudar escaneos interrumpidos
- [ ] **Validación de entrada**: Validación más estricta de parámetros

### Mejoras de UX
- [ ] **Interfaz gráfica**: GUI con tkinter o PyQt
- [ ] **Modo colores**: Salida con colores para mejor legibilidad
- [ ] **Filtros interactivos**: Filtrado de resultados en tiempo real
- [ ] **Historial**: Guardar historial de escaneos
- [ ] **Templates**: Plantillas de configuración predefinidas
- [ ] **Autocompletado**: Sugerencias de comandos y opciones

## 📝 Notas Técnicas

### Limitaciones Conocidas
1. **TCP SYN Scan**: En sistemas Unix requiere permisos root. En Windows funciona igual que Connect.
2. **OS Fingerprinting**: Actualmente no recolecta TTL values durante el escaneo, limitando la precisión.
3. **UDP Scan**: Puede ser lento y menos preciso que TCP debido a la naturaleza de UDP.
4. **Banner Grabbing**: Algunos servicios pueden no responder o requerir autenticación.

### Compatibilidad
- ✅ **Windows 10/11**: Totalmente compatible
- ✅ **Linux (Ubuntu, Debian, etc.)**: Compatible (requiere root para SYN scan)
- ✅ **macOS**: Compatible (requiere root para SYN scan)
- ⚠️ **Python 3.6+**: Requerido

## 📄 Licencia

Este proyecto es de código abierto y está disponible para uso educativo y legítimo.

## 👤 Autor

Desarrollado como parte del curso de Python y herramientas de seguridad.

## 🙏 Agradecimientos

- Inspirado en herramientas como Nmap, Masscan y otras herramientas de escaneo profesionales
- Comunidad de seguridad y pentesting por las mejores prácticas

---

**Nota**: Esta herramienta es útil para administradores de sistemas, ingenieros en redes, pentesters y estudiantes de seguridad informática. Siempre usa esta herramienta de manera ética y legal.

**Versión**: 1.0  
**Última actualización**: Diciembre 2024

