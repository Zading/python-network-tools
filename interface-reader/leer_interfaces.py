from netmiko import ConnectHandler
from datetime import datetime

def leer_interfaces():
    dispositivo = {
        "device_type": "cisco_ios",
        "host": "192.168.1.10",   # IP del switch
        "username": "ivan",
        "password": "1234",
        "secret": "1234"
    }

    try:
        conexion = ConnectHandler(**dispositivo)
        conexion.enable()

        print("Conectado al switch...")

        salida = conexion.send_command("show ip interface brief")

        # Guardar en archivo con timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        archivo = f"interfaces_{timestamp}.txt"

        with open(archivo, "w") as f:
            f.write(salida)

        print("Interfaces detectadas:")
        print(salida)
        print(f"\nArchivo generado: {archivo}")

        conexion.disconnect()

    except Exception as e:
        print(f"Error al conectarse: {e}")

leer_interfaces()
