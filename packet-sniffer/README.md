# 🔍 Network Sniffer PRO

Analizador de tráfico de red avanzado y optimizado para análisis de paquetes en tiempo real. Diseñado para ser eficiente en memoria y proporcionar análisis profundo de protocolos.

## 🚀 Características Principales

### ⚡ Optimizaciones de Eficiencia
- **Buffer Circular**: Limita el uso de memoria con `deque(maxlen=...)`
- **Almacenamiento Selectivo**: Solo guarda paquetes relevantes
- **Procesamiento Asíncrono**: Estadísticas en thread separado
- **Filtrado BPF**: Filtrado eficiente a nivel de kernel

### 📊 Análisis Avanzado
- **Análisis de Protocolos**:
  - TCP con análisis de flags (SYN, ACK, RST, FIN, etc.)
  - UDP con detección de servicios
  - ICMP con tipos y códigos
  - ARP para resolución de direcciones
  - HTTP con extracción de métodos, hosts y paths
  - DNS con queries y respuestas

### 🛡️ Detección de Anomalías

#### Detección Basada en Reglas
- **Port Scanning**: Detecta escaneos de puertos
- **Excessive ICMP**: Identifica flood de pings
- **Conexiones Sospechosas**: Analiza patrones anómalos
- **Alertas en Tiempo Real**: Notificaciones inmediatas

#### 🤖 Machine Learning para Detección de Anomalías (NUEVO)
- **Detección sin supervisión**: Usa Isolation Forest para detectar patrones anómalos
- **Entrenamiento automático**: Se entrena automáticamente durante la captura
- **Características avanzadas**: Analiza 22+ características por paquete
- **Re-entrenamiento dinámico**: Se re-entrena periódicamente con nuevos datos
- **Score de anomalía**: Proporciona un score de confianza para cada detección
- **Persistencia**: Guarda y carga modelos entrenados

### 📈 Estadísticas en Tiempo Real
- **Contadores de Protocolos**: TCP, UDP, ICMP, ARP, etc.
- **Top Conexiones**: Conexiones más activas
- **Top IPs**: IPs con más tráfico
- **Análisis de Bytes**: Tráfico por conexión
- **Duración de Conexiones**: Tiempo de vida de conexiones

### 💾 Exportación
- **PCAP**: Guarda capturas en formato estándar
- **Estadísticas TXT**: Exporta estadísticas a texto
- **Múltiples Formatos**: Compatible con Wireshark

## 📋 Requisitos

### Dependencias

#### Básicas (Requeridas)
```bash
pip install scapy
```

#### Machine Learning (Opcional pero Recomendado)
```bash
pip install scikit-learn numpy
```

**Nota**: En Linux, puede requerir permisos root para capturar paquetes:
```bash
sudo python sniffer.py
```

En Windows, puede requerir instalación de Npcap o WinPcap.

## 🔧 Uso

### Ejecución Básica

```bash
python sniffer.py
```

### Flujo de Uso

1. **Seleccionar Interfaz**: Elige la interfaz de red a monitorear
2. **Aplicar Filtro**: Selecciona filtro BPF o personalizado
3. **Configurar Límite**: Opcionalmente limita número de paquetes
4. **Monitorear**: Observa tráfico y estadísticas en tiempo real
5. **Exportar**: Guarda captura y estadísticas al finalizar

### Filtros BPF Comunes

El sniffer incluye filtros predefinidos:
- **Sin filtro**: Captura todo el tráfico
- **Solo TCP**: `tcp`
- **Solo UDP**: `udp`
- **Solo HTTP**: `tcp port 80`
- **Solo DNS**: `udp port 53`
- **Personalizado**: Cualquier filtro BPF válido

### Ejemplos de Filtros BPF

```bash
# Solo tráfico HTTP/HTTPS
tcp port 80 or tcp port 443

# Tráfico desde/hacia una IP específica
host 192.168.1.100

# Solo paquetes TCP SYN (nuevas conexiones)
tcp[tcpflags] & tcp-syn != 0

# Excluir tráfico local
not (host 127.0.0.1)

# Solo DNS queries
udp port 53 and udp[10] & 0x80 == 0
```

## 📊 Ejemplo de Salida

```
======================================================================
  🔍 NETWORK SNIFFER PRO
======================================================================

📡 Interfaces disponibles:
  1. eth0
  2. wlan0
  3. lo

Selecciona interfaz (1-3, Enter para default): 2
✓ Usando interfaz: wlan0

Filtros BPF comunes:
  1. Sin filtro (todos los paquetes)
  2. Solo TCP
  3. Solo UDP
  4. Solo HTTP (puerto 80)
  5. Solo DNS (puerto 53)
  6. Personalizado

Selecciona filtro (1-6): 1
✓ Sin filtro (capturando todo)

======================================================================
🚀 Iniciando captura... (CTRL+C para detener)
======================================================================

[14:23:15] 192.168.1.100 -> 8.8.8.8 | UDP 54321->53 | DNS Query: google.com
[14:23:15] 8.8.8.8 -> 192.168.1.100 | UDP 53->54321 | DNS Response: ['142.250.185.14']
[14:23:16] 192.168.1.100 -> 142.250.185.14 | TCP 54322->443 | Flags: SYN
[14:23:16] 142.250.185.14 -> 192.168.1.100 | TCP 443->54322 | Flags: SYN, ACK
[14:23:16] 192.168.1.100 -> 142.250.185.14 | TCP 54322->443 | Flags: ACK
[14:23:17] 192.168.1.100 -> 142.250.185.14 | TCP 54322->443 | HTTP GET www.google.com/

======================================================================
  📊 ESTADÍSTICAS EN TIEMPO REAL
======================================================================

📡 Protocolos:
  TCP        :    245 (45.2%)
  UDP        :    180 (33.2%)
  ICMP       :     15 ( 2.8%)
  ARP        :     12 ( 2.2%)
  OTROS      :     90 (16.6%)

🔗 Top 5 Conexiones:
  192.168.1.100->142.250.185.14:    145 pkts,   125430 bytes, 45.2s
  192.168.1.100->8.8.8.8        :     89 pkts,     8934 bytes, 12.3s
  192.168.1.50->192.168.1.1     :     23 pkts,     3456 bytes,  5.1s

🌐 Top 5 IPs por tráfico:
  192.168.1.100      :    234567 bytes (0.22 MB)
  142.250.185.14     :    125430 bytes (0.12 MB)
  8.8.8.8            :      8934 bytes (0.01 MB)

⚠️  Anomalías detectadas: 2
  [14:23:20] Port scan detected: 192.168.1.200:22
  [14:23:25] Excessive ICMP from 192.168.1.200

======================================================================
```

## 🔧 Mejoras de Eficiencia Implementadas

### 1. Buffer Circular
```python
packet_buffer = deque(maxlen=BUFFER_SIZE)  # Limita memoria
captured_packets = deque(maxlen=MAX_PACKETS_IN_MEMORY)
```
- **Antes**: Lista ilimitada que crecía sin control
- **Ahora**: Buffer circular que mantiene solo los últimos N paquetes
- **Beneficio**: Uso de memoria constante y predecible

### 2. Almacenamiento Selectivo
```python
sniff(store=False)  # No almacenar en memoria de scapy
```
- **Antes**: Scapy almacenaba todos los paquetes internamente
- **Ahora**: Solo procesamos y guardamos lo necesario
- **Beneficio**: Reducción significativa de uso de memoria

### 3. Threading para Estadísticas
```python
stats_thread = threading.Thread(target=mostrar_estadisticas, daemon=True)
```
- **Antes**: Estadísticas bloqueaban el procesamiento
- **Ahora**: Estadísticas en thread separado
- **Beneficio**: Procesamiento de paquetes sin interrupciones

### 4. Filtrado BPF Eficiente
- **Antes**: Filtrado en Python (lento)
- **Ahora**: Filtrado a nivel de kernel con BPF
- **Beneficio**: Mejor rendimiento y menos CPU

### 5. Análisis Condicional
- Solo analiza capas presentes en el paquete
- Evita procesamiento innecesario
- Manejo de errores robusto

## 📈 Comparación de Rendimiento

| Característica | Versión Original | Versión Optimizada |
|---------------|------------------|-------------------|
| Uso de Memoria | Ilimitado | Limitado (configurable) |
| Procesamiento | Bloqueante | Asíncrono |
| Filtrado | Python | Kernel (BPF) |
| Estadísticas | Manual | Automáticas |
| Análisis | Básico | Avanzado |
| Detección Anomalías | ❌ | ✅ |

## 🛡️ Detección de Anomalías

### Detección Basada en Reglas

El sniffer detecta automáticamente:

1. **Port Scanning**: Múltiples intentos de conexión a un puerto
2. **ICMP Flood**: Exceso de pings desde una IP
3. **Conexiones Anómalas**: Patrones sospechosos en flags TCP
4. **Tráfico Inusual**: Volúmenes anormales de datos

### 🤖 Machine Learning para Detección de Anomalías

#### Características

El sistema de ML analiza **22+ características** por paquete:

**Características del Paquete:**
- Tamaño del paquete
- Protocolo (TCP, UDP, ICMP, ARP)
- Presencia de datos Raw

**Características TCP:**
- Flags (SYN, ACK, RST, FIN, URG, PSH)
- Puerto origen y destino

**Características IP:**
- TTL
- Estado de fragmentación

**Características Contextuales:**
- Frecuencia de paquetes desde IP origen
- Frecuencia de paquetes hacia IP destino
- Tamaño promedio de paquetes recientes
- Hora y minuto de captura

#### Funcionamiento

1. **Extracción de Features**: Cada paquete se convierte en un vector de características
2. **Entrenamiento Automático**: El modelo se entrena con los primeros 50+ paquetes
3. **Detección en Tiempo Real**: Cada nuevo paquete se evalúa contra el modelo
4. **Re-entrenamiento**: El modelo se actualiza cada 500 paquetes para adaptarse
5. **Score de Anomalía**: Proporciona un score [0-1] indicando qué tan anómalo es

#### Algoritmo: Isolation Forest

- **Sin supervisión**: No requiere datos etiquetados
- **Eficiente**: Rápido incluso con muchos datos
- **Robusto**: Maneja bien datos con ruido
- **Adaptativo**: Se ajusta a patrones normales de la red

#### Uso

```bash
# Al iniciar el sniffer, se pregunta si habilitar ML
¿Habilitar detección de anomalías con Machine Learning? (s/n): s

# El modelo se entrena automáticamente
ℹ️  Modelo ML se entrenará automáticamente durante la captura
   (Se necesitan al menos 50 paquetes para entrenar)

# Durante la captura, se muestran alertas ML
🤖🤖🤖 ALERTA ML - ANOMALÍA DETECTADA 🤖🤖🤖
⏰ Hora: 14:23:45
📋 🤖 ML ANOMALY DETECTED: Score 0.85 (Threshold: 0.3)
📍 Origen: 192.168.1.100 -> Destino: 10.0.0.1
📊 Score de anomalía: 0.850
🔍 Tipo: TCP 54321->4444
```

#### Guardar y Cargar Modelos

El modelo entrenado se puede guardar para uso futuro:

```bash
# Al finalizar la captura
¿Guardar modelo ML entrenado? (s/n): s
✅ Modelo ML guardado en ml_model.pkl

# En la próxima ejecución, el modelo se carga automáticamente
✅ Modelo ML cargado desde archivo
```

#### Ventajas del ML

- **Detección de patrones complejos**: Identifica anomalías que las reglas simples no pueden
- **Adaptación automática**: Se ajusta a tu red específica
- **Menos falsos positivos**: Aprende qué es normal en tu entorno
- **Detección proactiva**: Encuentra amenazas antes de que se conviertan en ataques conocidos

#### Limitaciones

- Requiere datos iniciales para entrenar (mínimo 50 paquetes)
- El modelo mejora con más datos
- Puede tener falsos positivos inicialmente hasta que se adapte
- Requiere scikit-learn instalado (opcional)

## 💡 Consejos de Uso

### Para Análisis de Red
- Usa filtros específicos para reducir ruido
- Limita el número de paquetes para pruebas rápidas
- Exporta estadísticas para análisis posterior

### Para Seguridad
- Monitorea anomalías en tiempo real
- Revisa top conexiones para identificar tráfico sospechoso
- Guarda capturas PCAP para análisis forense

### Para Desarrollo
- Filtra por puerto de tu aplicación
- Analiza HTTP requests/responses
- Monitorea DNS queries

## ⚠️ Consideraciones

### Permisos
- **Linux/Mac**: Requiere permisos root para capturar paquetes
- **Windows**: Requiere Npcap/WinPcap instalado

### Rendimiento
- En redes muy activas, considera usar filtros
- Limita el número de paquetes si solo necesitas una muestra
- El buffer circular previene desbordamiento de memoria

### Legalidad
⚠️ **IMPORTANTE**: Solo usa este sniffer en:
- Tu propia red
- Redes con autorización explícita
- Entornos de laboratorio
- Para aprendizaje y educación

**NO uses para:**
- Interceptar tráfico sin autorización
- Actividades ilegales
- Espionaje de red

## 🔮 Mejoras Futuras

- [x] Machine Learning para detección de anomalías ✅ **IMPLEMENTADO**
- [ ] Análisis de contenido HTTP completo
- [ ] Detección de malware por patrones
- [ ] Exportación a base de datos
- [ ] Interfaz gráfica (GUI)
- [ ] Análisis de flujos (flows)
- [ ] Integración con IDS/IPS
- [ ] Modelos ML más avanzados (LSTM, Autoencoders)
- [ ] Clasificación de tipos de ataques con ML
- [ ] Dashboard de visualización de anomalías ML
- [ ] Exportación de features para análisis externo

## 📝 Notas Técnicas

### Estructura de Datos
- `deque`: Buffer circular eficiente
- `Counter`: Contadores rápidos
- `defaultdict`: Estadísticas por conexión
- Thread-safe con locks donde necesario

### Compatibilidad
- Python 3.6+
- Scapy 2.4+
- scikit-learn 0.20+ (opcional, para ML)
- numpy 1.15+ (opcional, para ML)
- Windows, Linux, macOS

### Estructura del Código ML

```
sniffer.py
├── Funciones ML
│   ├── extract_ml_features(): Extrae 22+ características por paquete
│   ├── train_ml_model(): Entrena Isolation Forest
│   ├── detect_ml_anomaly(): Detecta anomalías con ML
│   ├── save_ml_model(): Guarda modelo entrenado
│   └── load_ml_model(): Carga modelo pre-entrenado
│
└── Integración
    ├── ml_features_history: Historial de features (deque)
    ├── ml_model: Modelo Isolation Forest
    ├── ml_scaler: Normalizador de features
    └── ml_enabled: Flag de habilitación
```

---

**Desarrollado para análisis eficiente de tráfico de red** 🔍

