# Hacking Dashboard

Panel web para auditoría de seguridad ofensiva que actúa como interfaz remota para controlar una máquina **Kali Linux** vía SSH. Permite ejecutar herramientas de pentesting directamente desde el navegador con una interfaz estilo terminal (Matrix).

## ¿Qué hace?

El sistema funciona con **dos componentes**:

1. **Servidor Django** (Windows/Linux) — El panel web que se ejecuta en tu máquina anfitrión.
2. **Nodo Kali Linux** (VM VirtualBox) — La máquina remota que ejecuta realmente las herramientas de hacking.

El panel se conecta por SSH al Kali y ejecuta comandos como si estuvieras escribiendo directamente en su terminal, mostrando los resultados en el navegador.

## Funcionalidades

| Función | Herramienta | Descripción |
|---|---|---|
| Escaneo de red | `nmap -sn` | Descubre dispositivos activos en una subred |
| Escaneo de puertos | `nmap` (SYN, Connect, UDP, Xmas, FIN, NULL, ACK) | Detecta servicios abiertos en una IP objetivo |
| Auditoría web | `nikto` | Busca vulnerabilidades en servidores web |
| Enumeración de directorios | `dirb` | Fuerza bruta de rutas y archivos ocultos |
| Búsqueda de exploits | `msfconsole search` | Busca módulos en Metasploit Framework |
| Generación de payloads | `msfvenom` | Crea ejecutables maliciosos (.exe, .elf, .apk, .ps1, .py) |
| Terminal interactiva | `msfconsole` via `screen` | Terminal en vivo para controlar Meterpreter |
| Mago de auditoría | Pipeline automático | Descubre hosts, escanea servicios y recomienda exploits |

## Requisitos

### Hardware/Software base
- Python 3.10+
- Git (opcional)

### Máquina virtual Kali Linux
- [Kali Linux](https://www.kali.org/) (ISO o VM preconfigurada)
- **VirtualBox** (o VMware) con la VM de Kali
- SSH server en Kali (`openssh-server`)
- Las siguientes herramientas deben estar instaladas en Kali:
  - `nmap`
  - `nikto`
  - `dirb`
  - `metasploit-framework` (msfconsole, msfvenom)
  - `screen`
  - `ufw` / `iptables`

> La mayoría de estas herramientas ya vienen preinstaladas en Kali Linux.

## Instalación y configuración

### 1. Configurar Kali Linux en VirtualBox

1. Descarga e instala Kali Linux en VirtualBox.
2. Una vez dentro de Kali, instala y arranca el servidor SSH:
   ```bash
   sudo apt update
   sudo apt install openssh-server -y
   sudo service ssh start
   ```
3. Verifica la IP de tu Kali:
   ```bash
   ip a
   ```
   Normalmente será algo como `192.168.1.38`.

### 2. Configurar red en VirtualBox

Usa **Red NAT** o **Puente** y configura reenvío de puertos:

| Nombre | Protocolo | IP Anfitrión | Puerto Anfitrión | IP Destino | Puerto Destino |
|---|---|---|---|---|---|
| SSH | TCP | 127.0.0.1 | 2222 | 10.0.2.15 | 22 |

O simplemente usa red en modo **Puente (Bridged)** y conecta directo a la IP del Kali.

### 3. Clonar e instalar el proyecto

```bash
git clone <repo> hack
cd hack
```

### 4. Crear entorno virtual e instalar dependencias

```bash
python -m venv venv
venv\Scripts\activate      # Windows
# source venv/bin/activate  # Linux/Mac
pip install -r requirements.txt
```

### 5. Configurar variables de entorno

Edita el archivo `.env` con los datos de tu Kali:

```env
SECRET_KEY=django-insecure-...
SSH_HOST=192.168.1.38    # IP de tu Kali
SSH_PORT=22              # Puerto SSH (22 directo, o 2222 por forwarding)
SSH_USER=kali
SSH_PASS=kali
```

### 6. Iniciar el servidor Django

```bash
python manage.py migrate
python manage.py runserver
```

Abre `http://127.0.0.1:8000` en tu navegador.

## Estructura del proyecto

```
hack/
├── .env                     # Configuración SSH y secrets
├── manage.py                # Punto de entrada Django
├── requirements.txt         # Dependencias Python
├── db.sqlite3               # Base de datos local
├── hacking_project/         # Configuración del proyecto Django
│   ├── settings.py
│   └── urls.py              # Rutas de la API
├── dashboard/               # Aplicación principal
│   ├── views.py             # Lógica de todas las funciones de hacking
│   ├── templates/dashboard/index.html  # Interfaz web
│   └── static/dashboard/css/style.css  # Estilo Matrix
├── diag_kali.py             # Script de diagnóstico para Kali vía SSH
└── test_ssh.py              # Script para probar conexión SSH
```

## Advertencia

> **Este software es exclusivamente para fines educativos y auditorías de seguridad autorizadas.** El uso de estas herramientas contra sistemas sin consentimiento explícito es ilegal en la mayoría de países. Úsalo únicamente en tus propios sistemas o en entornos con permiso por escrito.
