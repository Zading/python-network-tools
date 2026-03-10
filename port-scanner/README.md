# 🔍 Escáner de Puertos Abiertos

Un escáner de puertos TCP rápido y completo que permite identificar puertos abiertos en un host objetivo, obtener banners de servicios y recopilar información detallada sobre los servicios detectados.

## ✨ Características

- **Escaneo rápido en paralelo**: Utiliza threading para escanear múltiples puertos simultáneamente
- **Múltiples modos de escaneo**: Puertos comunes, top 100, rango personalizado o todos los puertos
- **Obtención de banners**: Detecta banners de servicios específicos (FTP, SSH, HTTP, SMTP, MySQL, etc.)
- **Resolución de dominios**: Acepta tanto direcciones IP como nombres de dominio
- **Información detallada**: Muestra tiempo de respuesta, servicio identificado y banners
- **Configuración flexible**: Timeout y número de threads configurables
- **Exportación de resultados**: Guarda los resultados en archivos de texto
- **Sin dependencias externas**: Solo utiliza librerías estándar de Python

## 📋 Requisitos

- Python 3.6 o superior
- No requiere instalación de paquetes externos (solo librerías estándar)

## 🚀 Uso

### Ejecución básica

```bash
python escaneo_puertos.py
```

### Opciones de escaneo

El escáner ofrece 4 modos de escaneo:

1. **Puertos comunes** (22 puertos más usados)
   - Ideal para escaneos rápidos
   - Incluye: SSH, HTTP, HTTPS, FTP, MySQL, RDP, etc.

2. **Top 100 puertos**
   - Escanea los 100 puertos más comunes
   - Balance entre velocidad y cobertura

3. **Rango personalizado**
   - Permite especificar puerto inicial y final
   - Útil para escanear rangos específicos

4. **Todos los puertos (1-65535)**
   - Escaneo completo pero lento
   - Requiere confirmación antes de ejecutar

### Parámetros configurables

- **IP o dominio**: Dirección IP o nombre de dominio a escanear
- **Banners**: Opción para intentar obtener banners de servicios
- **Timeout**: Tiempo de espera por puerto (por defecto: 1.0 segundos)
- **Threads**: Número de hilos concurrentes (por defecto: 100, máximo: 200)

## 📊 Ejemplo de salida

```
======================================================================
  ESCÁNER DE PUERTOS ABIERTOS
======================================================================

Opciones de escaneo:
  1. Puertos comunes (22 puertos más usados)
  2. Top 100 puertos
  3. Rango personalizado
  4. Todos los puertos (1-65535) - LENTO

Selecciona una opción (1-4): 1

✓ Escaneando 22 puertos comunes...

Ingresa la IP o dominio a escanear: scanme.nmap.org
Resolviendo dominio 'scanme.nmap.org'...
✓ scanme.nmap.org -> 45.33.32.156

¿Intentar obtener banners? (s/n): s
Timeout por puerto en segundos (Enter para 1.0s): 
Número de threads (Enter para 100): 

======================================================================
Iniciando escaneo...
  Objetivo: scanme.nmap.org (45.33.32.156)
  Puertos: 22
  Threads: 100
  Timeout: 1.0s
  Banners: Sí
======================================================================

[████████████████████████████████████████████████] 100.0% - Escaneados: 22/22 - Encontrados: 3

======================================================================
  RESULTADOS DEL ESCANEO
======================================================================

Tiempo total: 2.45s
Puertos escaneados: 22
Puertos abiertos: 3
Puertos cerrados: 19
Velocidad: 9.0 puertos/segundo

----------------------------------------------------------------------
PUERTOS ABIERTOS:
----------------------------------------------------------------------

  ✓ Puerto    22 - SSH                 (Tiempo: 245.3ms)
      Banner: SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13

  ✓ Puerto    80 - HTTP                (Tiempo: 156.7ms)
      Banner: HTTP/1.1 200 OK

  ✓ Puerto  9929 - Desconocido         (Tiempo: 189.2ms)

======================================================================
```

## 🔧 Servicios Reconocidos

El escáner reconoce automáticamente los siguientes servicios comunes:

| Puerto | Servicio | Puerto | Servicio |
|--------|----------|--------|----------|
| 20 | FTP-DATA | 443 | HTTPS |
| 21 | FTP | 445 | SMB |
| 22 | SSH | 993 | IMAPS |
| 23 | Telnet | 995 | POP3S |
| 25 | SMTP | 1433 | MSSQL |
| 53 | DNS | 3306 | MySQL |
| 80 | HTTP | 3389 | RDP |
| 110 | POP3 | 5432 | PostgreSQL |
| 135 | MSRPC | 5900 | VNC |
| 139 | NetBIOS | 6379 | Redis |
| 143 | IMAP | 8080 | HTTP-ALT |
| | | 8443 | HTTPS-ALT |
| | | 27017 | MongoDB |

## 🎯 Casos de Uso

### Escaneo rápido de servicios comunes
```bash
# Opción 1: Puertos comunes
# Útil para verificar rápidamente servicios estándar
```

### Auditoría de seguridad
```bash
# Opción 2: Top 100 puertos
# Identifica servicios expuestos en el sistema
```

### Escaneo específico
```bash
# Opción 3: Rango personalizado
# Ejemplo: Escanear puertos 8000-8100 para aplicaciones web
```

### Análisis completo
```bash
# Opción 4: Todos los puertos
# Escaneo exhaustivo (puede tardar horas)
```

## 📝 Archivos de Salida

Los resultados se guardan en archivos de texto con el formato:
```
escaneo_puertos_YYYYMMDD_HHMMSS.txt
```

Cada archivo incluye:
- Fecha y hora del escaneo
- Objetivo escaneado
- Estadísticas del escaneo
- Lista detallada de puertos abiertos con banners

## ⚙️ Configuración Avanzada

### Optimización de velocidad

- **Más threads**: Aumenta el número de threads para escaneos más rápidos (máximo 200)
- **Timeout reducido**: Disminuye el timeout para escaneos rápidos (ej: 0.5s)
- **Sin banners**: Desactiva la obtención de banners para mayor velocidad

### Optimización de precisión

- **Más threads**: Reduce la carga por thread
- **Timeout aumentado**: Aumenta el timeout para redes lentas (ej: 2.0s)
- **Con banners**: Activa banners para identificar versiones de servicios

## 🔒 Consideraciones de Seguridad

⚠️ **Importante**: Este escáner está diseñado para uso legítimo únicamente:

- Solo escanea sistemas que te pertenecen o tienes autorización para escanear
- El escaneo de puertos puede ser detectado por sistemas de seguridad
- Algunos servicios pueden registrar intentos de conexión
- Respeta las políticas de seguridad de la red

## 🐛 Solución de Problemas

### El escaneo es muy lento
- Reduce el timeout
- Aumenta el número de threads
- Desactiva la obtención de banners

### No se resuelven los dominios
- Verifica la conexión a Internet
- Comprueba que el DNS esté funcionando
- Intenta usar la IP directamente

### No se detectan puertos abiertos
- Verifica que el host esté accesible (haz ping primero)
- Aumenta el timeout si la red es lenta
- Verifica que no haya firewall bloqueando las conexiones

### Errores de conexión
- Verifica que la IP/dominio sea correcto
- Comprueba que el host esté en línea
- Asegúrate de tener permisos de red

## 📚 Estructura del Código

```
escaneo_puertos.py
├── SERVICIOS_COMUNES: Diccionario de puertos y servicios
├── PUERTOS_COMUNES: Lista de 22 puertos más usados
├── PUERTOS_TOP_100: Lista de top 100 puertos
├── obtener_banner(): Obtiene banners específicos por protocolo
├── escanear_puerto(): Escanea un puerto individual
├── worker(): Hilo trabajador para escaneo paralelo
├── resolver_dominio(): Resuelve nombres de dominio
├── mostrar_progreso(): Muestra barra de progreso
└── main(): Función principal con interfaz de usuario
```

## 🚧 Posibles Mejoras Futuras

- [ ] Exportación a formatos JSON/CSV
- [ ] Escaneo de múltiples hosts simultáneos
- [ ] Detección de versiones de servicios
- [ ] Escaneo UDP (más complejo)
- [ ] Comparación de resultados entre escaneos
- [ ] Modo verbose con más detalles
- [ ] Filtros por tipo de servicio
- [ ] Integración con escáner de red

## 📄 Licencia

Este proyecto es de código abierto y está disponible para uso educativo y legítimo.

## 👤 Autor

Desarrollado como parte del curso de Python.

---

**Nota**: Este escáner es una herramienta educativa. Úsalo de manera responsable y ética.

