import os
import random
import subprocess
from datetime import datetime

# =========================
# CREAR DIRECTORIOS
# =========================
def crear_directorios():
    os.makedirs("logs/ficticios", exist_ok=True)
    os.makedirs("logs/reales", exist_ok=True)

# =========================
# LOGS FICTICIOS
# =========================
def generar_logs_ficticios():
    eventos = [
        "Interface Gi0/1 up",
        "Interface Gi0/2 down",
        "Nueva VLAN creada: 20",
        "DHCP lease asignado",
        "ARP conflict detectado",
        "CPU usage normal",
        "Link flapping detectado"
    ]

    fecha = datetime.now().strftime("%Y-%m-%d")
    archivo = f"logs/ficticios/log_ficticio_{fecha}.txt"

    with open(archivo, "a") as f:
        for _ in range(5):
            hora = datetime.now().strftime("%H:%M:%S")
            evento = random.choice(eventos)
            f.write(f"[{hora}] {evento}\n")

    print(f"Logs ficticios guardados en {archivo}")

# =========================
# LOGS REALES (RED/SISTEMA)
# =========================
def generar_logs_reales():
    fecha = datetime.now().strftime("%Y-%m-%d")
    archivo = f"C:Mis_Documentos_{fecha}.txt"

    comandos = {
        "interfaces": "ip a",
        "rutas": "ip route",
        "conexiones": "ss -tuln"
    }

    with open(archivo, "a") as f:
        f.write(f"Logs reales capturados el {datetime.now()}\n\n")

        for nombre, cmd in comandos.items():
            f.write(f"--- {nombre.upper()} ---\n")
            try:
                salida = subprocess.check_output(
                    cmd, shell=True, text=True
                )
                f.write(salida + "\n")
            except Exception as e:
                f.write(f"Error ejecutando {cmd}: {e}\n")

    print(f"Logs reales guardados en {archivo}")

# =========================
# MENÚ PRINCIPAL
# =========================
def menu():
    crear_directorios()

    while True:
        print("\n=== NETWORK LOG GENERATOR ===")
        print("1. Generar logs ficticios")
        print("2. Generar logs reales de red")
        print("3. Salir")

        opcion = input("Selecciona una opción: ")

        if opcion == "1":
            generar_logs_ficticios()
        elif opcion == "2":
            generar_logs_reales()
        elif opcion == "3":
            print("Cerrando bitácora...")
            break
        else:
            print("Opción inválida")

# =========================
# EJECUCIÓN
# =========================
menu()
