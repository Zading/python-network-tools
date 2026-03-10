# 🔍 Escáner de Red - Ping Multihost

Herramienta avanzada para escanear rangos de direcciones IP y detectar hosts activos en la red. Incluye detección automática de redes, identificación de dispositivos, y obtención de información detallada de cada host.

## ✨ Características

### Escaneo de Red
- ✅ **Múltiples formatos de entrada**: Soporta CIDR, rangos personalizados, IPs únicas y múltiples redes
- ✅ **Detección automática de redes**: Detecta automáticamente todas las redes locales (2.4 GHz, 5 GHz, Ethernet, etc.)
- ✅ **Escaneo paralelo**: Usa múltiples threads (hasta 100 simultáneos) para escaneo rápido
- ✅ **Solo hosts activos**: Muestra únicamente las IPs que responden al ping
- ✅ **Progreso en tiempo real**: Muestra el progreso del escaneo con estadísticas
- ✅ **Multiplataforma**: Funciona en Windows, Linux y macOS

### Información de Hosts
- ✅ **Hostname**: Resolución DNS inversa para obtener nombres de dispositivos
- ✅ **Dirección MAC**: Obtención de direcciones MAC (redes locales)
- ✅ **Fabricante**: Identificación automática del fabricante mediante API web
- ✅ **Sistema Operativo**: Detección basada en TTL y puertos
- ✅ **Latencia**: Medición de tiempo de respuesta
- ✅ **TTL**: Análisis de TTL para inferir sistema operativo

### Optimizaciones
- ✅ **Caché de vendors**: Sistema de caché local para evitar peticiones repetidas a APIs
- ✅ **Modo rápido**: Opción de escaneo rápido con menos intentos
- ✅ **Gestión inteligente de threads**: Ajuste automático según número de IPs
- ✅ **Exportación de resultados**: Guardado de resultados en archivo de texto

## 📋 Requisitos

- **Python 3.6+**: Versión mínima requerida
- **Sistema Operativo**: Windows, Linux, macOS
- **Acceso a la red**: Permisos para ejecutar ping y comandos ARP
- **Conexión a Internet** (opcional): Para obtener información de fabricantes vía API

### Librerías Utilizadas
- Librerías estándar de Python (sin dependencias externas)
- `socket`, `subprocess`, `threading`, `ipaddress`, `urllib`

## 🚀 Instalación

No requiere instalación. Solo descarga el archivo y ejecútalo:

```bash
python ping_multihost.py
```

O en sistemas Unix/Linux:

```bash
chmod +x ping_multihost.py
./ping_multihost.py
```

## 📖 Uso

### Ejecución Básica

```bash
python ping_multihost.py
```

### Formatos de Entrada Aceptados

1. **CIDR**: `192.168.1.0/24`
2. **Rango**: `192.168.1.1-254`
3. **IP única**: `192.168.1.1`
4. **Múltiples redes**: `192.168.1.0/24,192.168.2.0/24`

### Flujo de Uso

1. **Detección automática**: El script detecta automáticamente todas las redes locales
2. **Selección de red**: Elige escanear todas las redes, una específica, o ingresa manualmente
3. **Escaneo**: El script escanea en paralelo todas las IPs
4. **Resultados**: Muestra hosts activos con información detallada
5. **Exportación**: Opción de guardar resultados en archivo

## 📊 Ejemplo de Salida

```
============================================================
  ESCÁNER DE RED - Detección de Hosts Activos
  (Soporta 2.4 GHz, 5 GHz y todas las interfaces)
============================================================

✓ Redes locales detectadas: 2
  1. 192.168.1.0/24
  2. 192.168.2.0/24

Opciones:
  1. Escanear TODAS las redes detectadas (recomendado para 2.4/5 GHz)
  2. Escanear solo la primera red
  3. Ingresar red(s) manualmente

Seleccione opción (1/2/3) o Enter para todas: 1

✓ Escaneando 2 red(es): 192.168.1.0/24, 192.168.2.0/24
✓ Se escanearán 508 direcciones IP
  (Escaneo en paralelo: hasta 100 IPs simultáneas)

============================================================
Iniciando escaneo en paralelo...
============================================================

Escaneando en paralelo...

  ✓ 192.168.1.1      - Latencia: 2.3ms (router.local) [TP-Link]
  ✓ 192.168.1.100   - Latencia: 5.1ms (laptop.local) [Apple]
  ✓ 192.168.1.101   - Latencia: 3.2ms (phone.local) [Samsung]
Progreso: [150/508] (29.5%) - Encontrados: 12

============================================================
  RESULTADOS DEL ESCANEO
============================================================

Tiempo total: 15.67s
IPs escaneadas: 508
Hosts activos: 12 (2.4%)
Hosts inactivos: 496 (97.6%)
Velocidad: 32.4 IPs/segundo

------------------------------------------------------------
HOSTS ACTIVOS:
------------------------------------------------------------
  ✓ 192.168.1.1      - Latencia: 2.3ms | Hostname: router.local | MAC: AA:BB:CC:DD:EE:FF | Fabricante: TP-Link | OS: Router/Switch
  ✓ 192.168.1.100   - Latencia: 5.1ms | Hostname: laptop.local | MAC: 11:22:33:44:55:66 | Fabricante: Apple | OS: Linux/Unix/macOS/iOS
  ✓ 192.168.1.101   - Latencia: 3.2ms | Hostname: phone.local | MAC: 77:88:99:AA:BB:CC | Fabricante: Samsung | OS: Linux/Unix/macOS/iOS
  ...

✓ Resultados guardados en: resultados_escaneo_20241204_143022.txt
```

## 🔧 Características Técnicas

### Sistema de Caché de Fabricantes

El script utiliza un sistema inteligente de caché para obtener información de fabricantes:

- **API Web**: Consulta APIs públicas gratuitas (macvendors.com, macvendors.co)
- **Caché Local**: Guarda resultados en `mac_vendor_cache.json` para uso offline
- **Persistencia**: El caché se mantiene entre ejecuciones
- **Optimización**: Evita peticiones repetidas para las mismas MAC

### Detección de Redes

- **Windows**: Usa `ipconfig` para detectar todas las interfaces
- **Linux/Mac**: Usa `ip addr` o `ifconfig` para detectar interfaces
- **Múltiples redes**: Detecta automáticamente 2.4 GHz, 5 GHz, Ethernet, etc.

### Escaneo Paralelo

- **Threads**: Hasta 100 threads simultáneos (configurable)
- **Cola de trabajo**: Sistema de colas para distribución eficiente
- **Progreso en tiempo real**: Actualización continua del estado

## 💡 Casos de Uso

### 1. Auditoría de Red Local
```bash
# Escanear toda la red para identificar dispositivos conectados
python ping_multihost.py
# Seleccionar: Escanear todas las redes detectadas
```

### 2. Detección de Dispositivos
```bash
# Encontrar todos los dispositivos en una red específica
python ping_multihost.py
# Ingresar: 192.168.1.0/24
```

### 3. Identificación de Fabricantes
```bash
# Identificar qué dispositivos hay en la red y sus fabricantes
python ping_multihost.py
# El script mostrará automáticamente los fabricantes detectados
```

### 4. Troubleshooting
```bash
# Verificar qué hosts están activos en un rango específico
python ping_multihost.py
# Ingresar: 192.168.1.1-100
```

## ⚙️ Configuración

### Parámetros Ajustables

Puedes modificar estos valores en el código según tus necesidades:

- **Threads**: `num_threads = min(100, total_ips)` - Máximo de threads simultáneos
- **Timeout**: `timeout=2` - Tiempo de espera para ping
- **Intentos**: `attempts=2` - Número de intentos por IP
- **Modo rápido**: `fast_mode=True` - Escaneo rápido con menos intentos

## 📁 Archivos Generados

### Resultados de Escaneo
```
resultados_escaneo_YYYYMMDD_HHMMSS.txt
```
Contiene:
- Fecha y hora del escaneo
- Estadísticas completas
- Lista detallada de hosts activos
- Información de cada host (IP, hostname, MAC, fabricante, OS)

### Caché de Fabricantes
```
mac_vendor_cache.json
```
Almacena:
- Mapeo de OUI (primeros 3 octetos de MAC) a fabricantes
- Se actualiza automáticamente con nuevas consultas
- Permite uso offline después de la primera ejecución

## ⚠️ Consideraciones

### Limitaciones
- **Ping bloqueado**: Algunos hosts pueden no responder al ping aunque estén activos (firewall)
- **MAC Address**: Solo disponible en redes locales (mismo segmento de red)
- **Hostname**: Requiere DNS inverso configurado
- **Conexión a Internet**: Necesaria para obtener fabricantes nuevos (usa caché si no hay conexión)

### Mejores Prácticas
- Usar con permisos de administrador para mejor precisión
- El escaneo puede tomar tiempo en rangos grandes
- El caché mejora el rendimiento en escaneos repetidos
- Guardar resultados para análisis posterior

## 🔧 Mejoras Implementadas

### Versión Actual
1. ✅ **Detección automática de múltiples redes**: Detecta 2.4 GHz, 5 GHz, Ethernet, etc.
2. ✅ **API web para fabricantes**: Eliminada base de datos hardcodeada, uso de APIs actualizadas
3. ✅ **Sistema de caché local**: Caché persistente para uso offline
4. ✅ **Información detallada**: Hostname, MAC, fabricante, OS, latencia, TTL
5. ✅ **Escaneo paralelo optimizado**: Hasta 100 threads simultáneos
6. ✅ **Exportación de resultados**: Guardado en archivo de texto
7. ✅ **Progreso en tiempo real**: Actualización continua del estado
8. ✅ **Manejo de errores robusto**: Funciona con o sin conexión a internet

## 🚧 Posibles Mejoras Futuras

### ⚡ Quick Wins - Mejoras Rápidas (Fáciles de Implementar)

Estas mejoras pueden implementarse rápidamente con alto impacto:

1. **Exportación a CSV** (30 min)
   ```python
   import csv
   # Añadir función export_to_csv() similar a save_results_to_file()
   ```

2. **Argumentos de línea de comandos** (1 hora)
   ```python
   import argparse
   # Permitir: python ping_multihost.py --range 192.168.1.0/24 --threads 50
   ```

3. **Progress bar con tqdm** (15 min)
   ```python
   from tqdm import tqdm
   # Reemplazar print de progreso con tqdm
   ```

4. **Caché de DNS** (20 min)
   ```python
   dns_cache = {}
   # Guardar resoluciones DNS para evitar consultas repetidas
   ```

5. **Modo verbose/silencioso** (30 min)
   ```python
   VERBOSE = True
   def log(message):
       if VERBOSE:
           print(message)
   ```

6. **Validación de entrada mejorada** (45 min)
   ```python
   def validate_network_input(input_str):
       # Validar antes de parsear
       pass
   ```

7. **Exportación a JSON** (20 min)
   ```python
   import json
   # Exportar resultados en formato JSON estructurado
   ```

8. **Colores básicos** (30 min)
   ```python
   # Usar códigos ANSI o colorama para output con colores
   GREEN = '\033[92m'
   RED = '\033[91m'
   ```

## 🚧 Posibles Mejoras Futuras

### 🔴 Prioridad Alta - Mejoras Críticas

#### Mejoras de Código y Estabilidad
- [ ] **Manejo de excepciones mejorado**: Capturar excepciones específicas en lugar de `except Exception`
- [ ] **Validación de entrada robusta**: Validar rangos de IPs antes de escanear (evitar escaneos inválidos)
- [ ] **Timeout configurable**: Permitir al usuario configurar timeouts por IP
- [ ] **Límite de threads dinámico**: Ajustar automáticamente según recursos del sistema
- [ ] **Cleanup de recursos**: Asegurar cierre correcto de threads y conexiones
- [ ] **Manejo de interrupciones**: Mejor manejo de Ctrl+C para guardar progreso

#### Mejoras de Funcionalidad Core
- [ ] **Exportación a CSV/JSON**: Añadir exportación a formatos estructurados (fácil de implementar)
- [ ] **Modo silencioso/verbose**: Opciones `-q` (quiet) y `-v` (verbose) para control de output
- [ ] **Argumentos de línea de comandos**: Soporte para `argparse` para uso no interactivo
- [ ] **Caché de DNS**: Caché local de resoluciones DNS para evitar consultas repetidas
- [ ] **Progress bar con ETA**: Mostrar tiempo estimado de finalización

### 🟡 Prioridad Media - Mejoras Importantes

#### Funcionalidades Adicionales
- [ ] **Interfaz gráfica (GUI)**: Crear GUI con tkinter para usuarios no técnicos
- [ ] **Exportación a XML**: Formato compatible con otras herramientas
- [ ] **Historial de escaneos**: Guardar historial y comparar cambios entre escaneos
- [ ] **Filtros de resultados**: Filtrar por fabricante, OS, latencia, etc.
- [ ] **Modo colores**: Usar `colorama` o `rich` para output con colores
- [ ] **Resume scan**: Guardar progreso y poder reanudar escaneos interrumpidos
- [ ] **Configuración externa**: Archivo `config.json` o `config.yaml` para configuración

#### Mejoras de Rendimiento
- [ ] **Escaneo adaptativo**: Ajustar velocidad según latencia de red detectada
- [ ] **Pool de conexiones HTTP**: Reutilizar conexiones para APIs (usar `requests.Session`)
- [ ] **Priorización de IPs**: Escanear primero IPs comunes (gateway, DNS, etc.)
- [ ] **Batch processing**: Procesar información de hosts en lotes para mejor rendimiento
- [ ] **Streaming de resultados**: Mostrar resultados en tiempo real mientras se escanean

#### Mejoras de Detección
- [ ] **OS fingerprinting mejorado**: Usar múltiples técnicas (TTL, puertos, banners)
- [ ] **Detección de dispositivos mejorada**: Mejorar detección de tipos de dispositivos Apple
- [ ] **Detección de servicios básicos**: Escanear puertos comunes (22, 80, 443) en hosts activos
- [ ] **Análisis de hostname**: Inferir tipo de dispositivo desde hostname (router, printer, etc.)

### 🟢 Prioridad Baja - Mejoras a Largo Plazo

#### Funcionalidades Avanzadas
- [ ] **Escaneo de puertos completo**: Integración con escaneo de puertos (TCP/UDP)
- [ ] **Detección de servicios**: Identificar servicios corriendo en cada host
- [ ] **Base de datos SQLite**: Almacenamiento persistente de resultados históricos
- [ ] **Dashboard web**: Interfaz web con Flask/FastAPI para visualización
- [ ] **API REST**: API para integración con otras herramientas
- [ ] **Mapa de red**: Visualización gráfica de la topología de red
- [ ] **Integración con Nmap**: Usar Nmap para escaneos más avanzados
- [ ] **Detección de vulnerabilidades**: Escaneo básico de vulnerabilidades conocidas

#### Mejoras de Infraestructura
- [ ] **IPv6 support**: Soporte completo para direcciones IPv6
- [ ] **Tests unitarios**: Suite completa de pruebas automatizadas con pytest
- [ ] **CI/CD**: Integración continua y despliegue automático
- [ ] **Documentación API**: Generar documentación automática con Sphinx
- [ ] **Docker container**: Contenedor Docker para fácil despliegue
- [ ] **Logging estructurado**: Sistema de logging con niveles y rotación

#### Mejoras de Seguridad
- [ ] **Cifrado de caché**: Cifrar información sensible en el caché
- [ ] **Auditoría de seguridad**: Detección de dispositivos no autorizados
- [ ] **Análisis de comportamiento**: Detectar comportamientos anómalos
- [ ] **Integración con SIEM**: Envío de resultados a sistemas SIEM

### 💡 Mejoras Específicas de Código

#### Optimizaciones de Rendimiento
```python
# 1. Usar ThreadPoolExecutor en lugar de threading.Thread manual
from concurrent.futures import ThreadPoolExecutor

# 2. Implementar caché de DNS
dns_cache = {}
def get_hostname_cached(ip):
    if ip not in dns_cache:
        dns_cache[ip] = get_hostname(ip)
    return dns_cache[ip]

# 3. Batch processing de información de hosts
def get_host_info_batch(ips):
    # Procesar múltiples IPs en paralelo
    pass

# 4. Usar requests.Session para APIs
import requests
session = requests.Session()
```

#### Mejoras de UX
```python
# 1. Progress bar con rich o tqdm
from tqdm import tqdm
for ip in tqdm(ips_to_scan, desc="Escaneando"):
    ...

# 2. Colores con colorama
from colorama import Fore, Style
print(f"{Fore.GREEN}✓ Host activo{Style.RESET_ALL}")

# 3. Argumentos de línea de comandos
import argparse
parser = argparse.ArgumentParser()
parser.add_argument('--range', help='Rango de IPs')
parser.add_argument('--threads', type=int, default=100)
```

#### Mejoras de Estabilidad
```python
# 1. Context managers para recursos
from contextlib import contextmanager

# 2. Retry con backoff exponencial
import time
def retry_with_backoff(func, max_retries=3):
    for i in range(max_retries):
        try:
            return func()
        except Exception:
            time.sleep(2 ** i)
    return None

# 3. Validación de entrada
def validate_ip_range(start, end):
    try:
        start_ip = ipaddress.IPv4Address(start)
        end_ip = ipaddress.IPv4Address(end)
        return start_ip < end_ip
    except:
        return False
```

### 📊 Roadmap Sugerido

#### Fase 1 (Corto Plazo - 1-2 semanas)
1. Añadir argumentos de línea de comandos
2. Exportación a CSV/JSON
3. Progress bar mejorado con ETA
4. Caché de DNS
5. Manejo de excepciones mejorado

#### Fase 2 (Mediano Plazo - 1 mes)
1. Interfaz gráfica básica (tkinter)
2. Historial de escaneos
3. Filtros de resultados
4. Modo colores
5. Configuración externa

#### Fase 3 (Largo Plazo - 2-3 meses)
1. Escaneo de puertos integrado
2. Dashboard web
3. Base de datos SQLite
4. API REST
5. Integración con Nmap

## 📝 Notas Técnicas

### Arquitectura Actual
- **Threading**: Usa `threading.Thread` para paralelización (hasta 100 threads)
- **Colas**: Sistema de colas (`Queue`) para distribución de trabajo
- **Caché**: Sistema de caché en memoria y archivo (`mac_vendor_cache.json`)
- **APIs**: Múltiples APIs como fallback (macvendors.com, macvendors.co)
- **Parsing**: Uso de `ipaddress` para validación y parsing de redes
- **Subprocess**: Uso de `subprocess` para comandos del sistema (ping, arp)

### Estructura del Código
```
ping_multihost.py
├── Funciones de Red
│   ├── ping_host(): Escaneo ICMP con múltiples intentos
│   ├── get_hostname(): Resolución DNS inversa
│   ├── get_mac_address(): Obtención de MAC vía ARP
│   └── get_local_network(): Detección de red local
│
├── Funciones de Información
│   ├── get_vendor_from_mac(): Obtención de fabricante (API + caché)
│   ├── get_os_from_ttl(): Inferencia de OS desde TTL
│   ├── detect_apple_device_type(): Detección de dispositivos Apple
│   └── get_host_info(): Recopilación completa de información
│
├── Funciones de Parsing
│   ├── parse_network_input(): Parseo de entrada del usuario
│   ├── parse_single_network(): Parseo de red individual
│   └── get_all_local_networks(): Detección de múltiples redes
│
├── Funciones de Exportación
│   ├── save_results_to_file(): Guardado en archivo de texto
│   └── save_vendor_cache(): Guardado de caché de vendors
│
├── Funciones de Escaneo
│   ├── scan_worker(): Worker thread para escaneo paralelo
│   └── main(): Función principal con interfaz interactiva
│
└── Utilidades
    ├── extract_latency(): Extracción de latencia del output
    ├── extract_ttl(): Extracción de TTL del output
    └── load_vendor_cache(): Carga de caché de vendors
```

### Compatibilidad
- ✅ **Windows 10/11**: Totalmente compatible (usa `ping -n` y `arp -a`)
- ✅ **Linux (Ubuntu, Debian, etc.)**: Compatible (usa `ping -c` y `arp -n`)
- ✅ **macOS**: Compatible (usa `ping -c` y `arp -n`)
- ⚠️ **Python 3.6+**: Requerido (usa `ipaddress`, `urllib`, `json`)

### Limitaciones Conocidas del Código Actual
1. **Threading manual**: Podría usar `ThreadPoolExecutor` para mejor gestión
2. **Sin validación de entrada**: No valida rangos antes de escanear
3. **Manejo de excepciones genérico**: Usa `except Exception` en varios lugares
4. **Sin límite de memoria**: En escaneos muy grandes puede consumir mucha memoria
5. **Sin resume**: Si se interrumpe, se pierde todo el progreso
6. **Hostname secuencial**: Obtiene hostname de forma secuencial (podría ser paralelo)
7. **Sin rate limiting**: Puede saturar la red en escaneos grandes
8. **Caché no expira**: El caché de vendors nunca expira (podría tener TTL)

## 📄 Licencia

Este proyecto es de código abierto y está disponible para uso educativo y legítimo.

## 👤 Autor

Desarrollado como parte del curso de Python y herramientas de red.

## 🙏 Agradecimientos

- APIs de MAC vendors por proporcionar servicios gratuitos
- Comunidad de Python por las mejores prácticas
- Herramientas como Nmap por la inspiración

---

**Nota**: Esta herramienta es útil para administradores de sistemas, ingenieros en redes, y estudiantes de redes. Siempre usa esta herramienta de manera ética y legal, solo en redes que posees o tienes autorización para escanear.

## 💻 Ejemplos de Implementación de Mejoras

### Ejemplo 1: Añadir Argumentos de Línea de Comandos

```python
import argparse

def parse_arguments():
    parser = argparse.ArgumentParser(
        description='Escáner de red - Ping Multihost',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        '--range', '-r',
        help='Rango de IPs a escanear (ej: 192.168.1.0/24)'
    )
    parser.add_argument(
        '--threads', '-t',
        type=int,
        default=100,
        help='Número de threads simultáneos (default: 100)'
    )
    parser.add_argument(
        '--output', '-o',
        help='Archivo de salida para resultados'
    )
    parser.add_argument(
        '--format',
        choices=['txt', 'csv', 'json'],
        default='txt',
        help='Formato de exportación (default: txt)'
    )
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Modo silencioso (solo errores)'
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Modo verbose (más información)'
    )
    return parser.parse_args()
```

### Ejemplo 2: Exportación a CSV

```python
import csv
from datetime import datetime

def export_to_csv(alive_hosts, filename=None):
    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"scan_results_{timestamp}.csv"
    
    with open(filename, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['IP', 'Latency (ms)', 'Hostname', 'MAC', 'Vendor', 'OS', 'TTL'])
        
        for ip, latency, host_info in alive_hosts:
            writer.writerow([
                ip,
                f"{latency:.2f}" if latency else "N/A",
                host_info.get('hostname', 'N/A'),
                host_info.get('mac', 'N/A'),
                host_info.get('vendor', 'N/A'),
                host_info.get('os', 'N/A'),
                host_info.get('ttl', 'N/A')
            ])
    
    return filename
```

### Ejemplo 3: Progress Bar con tqdm

```python
from tqdm import tqdm

def main():
    # ... código existente ...
    
    # Reemplazar el sistema de progreso actual con tqdm
    with tqdm(total=total_ips, desc="Escaneando", unit="IP") as pbar:
        processed = 0
        while processed < total_ips:
            try:
                result_type, ip, latency, host_info = results_queue.get(timeout=0.5)
                processed += 1
                pbar.update(1)
                
                if result_type == 'alive':
                    alive.append((ip, latency, host_info))
                    pbar.set_postfix({'Encontrados': len(alive)})
            except:
                pbar.n = progress_counter[0]
                pbar.refresh()
                time.sleep(0.05)
```

### Ejemplo 4: Caché de DNS

```python
_dns_cache = {}
_dns_cache_file = "dns_cache.json"

def load_dns_cache():
    global _dns_cache
    if os.path.exists(_dns_cache_file):
        try:
            with open(_dns_cache_file, 'r') as f:
                _dns_cache = json.load(f)
        except:
            _dns_cache = {}

def get_hostname_cached(ip):
    if ip in _dns_cache:
        return _dns_cache[ip]
    
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        _dns_cache[ip] = hostname
        return hostname
    except:
        _dns_cache[ip] = None
        return None

def save_dns_cache():
    try:
        with open(_dns_cache_file, 'w') as f:
            json.dump(_dns_cache, f)
    except:
        pass
```

### Ejemplo 5: Modo Colores

```python
try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    COLORS_ENABLED = True
except ImportError:
    COLORS_ENABLED = False
    # Fallback a códigos ANSI básicos
    class Fore:
        GREEN = '\033[92m'
        RED = '\033[91m'
        YELLOW = '\033[93m'
        BLUE = '\033[94m'
        CYAN = '\033[96m'
    class Style:
        RESET_ALL = '\033[0m'
        BRIGHT = '\033[1m'

def print_success(message):
    if COLORS_ENABLED:
        print(f"{Fore.GREEN}✓ {message}{Style.RESET_ALL}")
    else:
        print(f"✓ {message}")

def print_error(message):
    if COLORS_ENABLED:
        print(f"{Fore.RED}✗ {message}{Style.RESET_ALL}")
    else:
        print(f"✗ {message}")
```

### Ejemplo 6: ThreadPoolExecutor (Mejor que threading.Thread)

```python
from concurrent.futures import ThreadPoolExecutor, as_completed

def main():
    # ... código existente ...
    
    # Reemplazar threading.Thread con ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        # Enviar todas las tareas
        futures = {
            executor.submit(scan_worker_task, ip): ip 
            for ip in ips_to_scan
        }
        
        # Procesar resultados conforme se completan
        for future in as_completed(futures):
            ip = futures[future]
            try:
                result = future.result()
                if result['is_alive']:
                    alive.append((ip, result['latency'], result['host_info']))
            except Exception as e:
                print(f"Error escaneando {ip}: {e}")
```

**Versión**: 2.0  
**Última actualización**: Diciembre 2024
