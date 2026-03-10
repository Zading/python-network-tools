# 🛡️ ARP Spoofing Detector PRO

Detector avanzado de ataques ARP spoofing y Man-in-the-Middle (MITM) que identifica múltiples patrones de ataque en tiempo real.

## 🎯 Características

### **Detección de Múltiples Patrones**

1. **Cambio de MAC para IPs conocidas**
   - Detecta cuando una IP cambia su dirección MAC
   - Indica posible suplantación de identidad

2. **Múltiples IPs para una misma MAC**
   - Identifica cuando una MAC está asociada a más de 3 IPs
   - Patrón típico de herramientas de ataque (ettercap, arpspoof)

3. **Múltiples MACs para una misma IP (Duplicado ARP)**
   - Detecta cuando varias MACs responden para la misma IP
   - Indica MITM activo en la red

4. **Gratuitous ARP Sospechoso**
   - Detecta exceso de paquetes Gratuitous ARP
   - Puede indicar intento de envenenamiento de tabla ARP

### **Funcionalidades Adicionales**

- ✅ **Interfaz de usuario mejorada** con estadísticas en tiempo real
- ✅ **Sonido de alarma** para alertas críticas y altas
- ✅ **Selección de interfaz de red**
- ✅ **Guardado de logs** de alertas
- ✅ **Manejo robusto de Ctrl+C**
- ✅ **Estadísticas detalladas** de tráfico ARP

## 📋 Requisitos

```bash
pip install scapy
```

**Nota**: En Windows, puede requerir permisos de administrador para capturar paquetes.

## 🚀 Uso

### **Ejecución Básica**

```bash
python det_arp_spoof.py
```

### **Pasos de Uso**

1. **Seleccionar interfaz de red**
   - El programa mostrará las interfaces disponibles
   - Selecciona la interfaz que tiene tu IP asignada

2. **Monitoreo en tiempo real**
   - El detector comenzará a capturar paquetes ARP
   - Verás información de cada paquete ARP recibido

3. **Alertas automáticas**
   - Cuando se detecte un ataque, verás una alerta destacada
   - Se reproducirá un sonido de alarma (Windows)

4. **Estadísticas periódicas**
   - Cada 5 segundos se mostrarán estadísticas
   - Incluye contadores de paquetes y detecciones

5. **Detener con Ctrl+C**
   - Presiona Ctrl+C para detener la captura
   - Opción de guardar log de alertas

## 📊 Tipos de Alertas

### **🚨 CRITICA**
- Cambio de MAC para IPs conocidas
- Múltiples MACs para una misma IP (duplicado ARP)
- **Acción**: Investigar inmediatamente, posible MITM activo

### **⚠️ ALTA**
- Múltiples IPs para una misma MAC (más de 3)
- **Acción**: Verificar si es legítimo o ataque

### **⚡ MEDIA**
- Exceso de Gratuitous ARP
- **Acción**: Monitorear más de cerca

### **ℹ️ INFO**
- Información general del tráfico ARP

## 🔍 Interpretación de Resultados

### **Cambio de MAC Detectado**
```
🚨 ARP SPOOFING: Cambio de MAC detectado para 192.168.1.1
   MAC anterior: aa:bb:cc:dd:ee:ff
   MAC nueva: 11:22:33:44:55:66
```
**Significado**: Alguien está suplantando la identidad de esa IP.

### **Múltiples MACs para una IP**
```
🚨 DUPLICADO ARP: Múltiples MACs responden para 192.168.1.1
   MACs: ['aa:bb:cc:dd:ee:ff', '11:22:33:44:55:66']
```
**Significado**: MITM activo - dos dispositivos están respondiendo por la misma IP.

### **Múltiples IPs para una MAC**
```
⚠️ MAC sospechosa: 11:22:33:44:55:66 está asociada a múltiples IPs
   IPs asociadas: ['192.168.1.1', '192.168.1.2', '192.168.1.3', '192.168.1.4']
```
**Significado**: Posible herramienta de ataque (ettercap, arpspoof) en uso.

## 📝 Logs

El detector puede guardar un log de todas las alertas detectadas:

```
arp_spoofing_log_20251206_123456.txt
```

El log incluye:
- Timestamp de cada alerta
- Severidad
- Mensaje detallado
- Información adicional (MACs, IPs, etc.)

## ⚙️ Configuración

### **Ajustar Intervalo de Estadísticas**

En el código, modifica:
```python
STATS_INTERVAL = 5  # Segundos entre estadísticas
```

### **Ajustar Umbrales de Detección**

```python
# Para múltiples IPs por MAC
if len(mac_to_ips[mac]) > 3:  # Cambiar 3 por otro valor

# Para Gratuitous ARP
if stats["gratuitous_arp"] > 10:  # Cambiar 10 por otro valor
```

## 🛠️ Solución de Problemas

### **"Permission denied" o "Access denied"**

**Solución**: Ejecuta como administrador:
- Windows: Click derecho → "Ejecutar como administrador"
- Linux/Mac: `sudo python det_arp_spoof.py`

### **No detecta paquetes ARP**

**Solución**:
- Verifica que seleccionaste la interfaz correcta
- Asegúrate de que hay tráfico ARP en la red
- Prueba con otra interfaz

### **Sonido de alarma no funciona**

**Solución**:
- En Windows, debería funcionar automáticamente
- En Linux, instala `beep`: `sudo apt-get install beep`
- El sonido es opcional, las alertas visuales siempre funcionan

## 🔒 Consideraciones de Seguridad

- ⚠️ **Solo monitorea redes que posees o tienes autorización**
- ⚠️ **No interceptes tráfico sin consentimiento**
- ✅ **Usa esta herramienta solo para seguridad legítima**
- ✅ **Documenta tus hallazgos apropiadamente**

## 📚 Información Técnica

### **Cómo Funciona**

1. **Captura paquetes ARP** usando Scapy
2. **Analiza cada paquete** para detectar patrones sospechosos
3. **Mantiene tablas** de asignaciones IP-MAC
4. **Compara** nuevas asignaciones con las conocidas
5. **Genera alertas** cuando detecta anomalías

### **Patrones Detectados**

- **ARP Reply con cambio de MAC**: Suplantación de identidad
- **Duplicado ARP**: Múltiples respuestas para una IP
- **MAC con múltiples IPs**: Herramienta de ataque
- **Gratuitous ARP excesivo**: Envenenamiento de tabla ARP

## 🎯 Casos de Uso

1. **Monitoreo de red corporativa**
   - Detectar ataques MITM en tiempo real
   - Alertar sobre actividad sospechosa

2. **Auditoría de seguridad**
   - Verificar integridad de la tabla ARP
   - Identificar dispositivos no autorizados

3. **Investigación forense**
   - Analizar logs de ataques ARP
   - Documentar evidencia de MITM

## 📞 Soporte

Si encuentras problemas o tienes sugerencias, revisa:
- Los logs generados
- Las estadísticas en tiempo real
- La configuración de la interfaz de red

---

**¡Protege tu red contra ataques ARP spoofing!** 🛡️

