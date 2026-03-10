# 🌐 Validador y Analizador de Direcciones IP (GUI)

Aplicación de escritorio para validar y analizar direcciones IPv4, calcular subredes (VLSM y tamaño fijo) y convertir entre binario/decimal. Incluye exportación a TXT/CSV/PDF/Excel y un visor de hosts completo (red, gateway, hosts y broadcast).

## ✨ Características

- **Interfaz gráfica profesional** con pestañas por módulo
- **Análisis completo** de IP y red (clase, tipo, propiedades)
- **VLSM avanzado** con rangos de red y hosts por subred
- **Subredes fijas** con rangos y capacidades
- **Conversión binario/decimal** automática
- **Exportación** a TXT, CSV, PDF y Excel
- **Listado completo de hosts** (incluye gateway y broadcast)

## 📋 Requisitos

- Python 3.8 o superior
- Dependencias opcionales:
  - PDF: `reportlab`
  - Excel: `openpyxl`

Instalación opcional:
```bash
pip install reportlab openpyxl
```

## 🚀 Uso

### Ejecutar la app
```bash
python validador_ip..py
```

### Módulos disponibles

- **Análisis IP**: valida la IP, muestra red/broadcast/hosts y propiedades.
- **VLSM**: agrega requerimientos por subred y calcula resultados.
  - Puedes ingresar la red base con `/prefijo` o usar el campo **Mascara**.
- **Subredes fijas**: divide una red en N subredes iguales.
- **Binario / Decimal**: conversión con desglose por octetos.

### Ver hosts en pantalla

En **VLSM** y **Subredes fijas**, usa el botón **Ver hosts** para ver:
- Red
- Gateway (primer host)
- Hosts utilizables
- Broadcast

## 📤 Exportaciones

Disponibles en cada módulo:
- **TXT** (Guardar)
- **CSV**
- **PDF** (requiere `reportlab`)
- **XLSX** (requiere `openpyxl`)

En Excel se agrega una hoja **Hosts** con el listado completo.

## 🧩 Crear ejecutable (Windows)

Instala PyInstaller:
```bash
pip install pyinstaller
```

Genera el ejecutable:
```bash
pyinstaller --onefile --noconsole --name ValidadorIP "validador_ip..py"
```

El ejecutable quedará en `dist/ValidadorIP.exe`.

## 🔒 Consideraciones

- Solo IPv4 (no IPv6).
- En redes grandes, el listado completo de hosts puede ser extenso.

## 📄 Licencia

Uso educativo y legítimo.
