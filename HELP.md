# Entropy-AV — Guía Completa

## 📋 Índice

1. [Introducción](#1-introducción)
2. [Interfaz y Navegación](#2-interfaz-y-navegación)
3. [Dashboard (Panel Principal)](#3-dashboard)
4. [Escaneos](#4-escaneos)
5. [Protección en Tiempo Real](#5-protección)
6. [Análisis Cloud (VirusTotal, MalwareBazaar, CIRCL)](#6-cloud)
7. [Entorno Aislado (Sandbox)](#7-sandbox)
8. [Herramientas](#8-herramientas)
9. [Monitor de Red](#9-red)
10. [Monitor de Procesos](#10-procesos)
11. [Extensiones de Navegador](#11-extensiones)
12. [Dispositivos USB](#12-usb)
13. [Configuración](#13-configuración)
14. [Línea de Comandos](#14-cli)
15. [Preguntas Frecuentes](#15-faq)

---

## 1. Introducción

**Entropy-AV** es un antivirus multiplataforma para Linux con detección basada en:

- **Firmas locales** — motor Aho-Corasick con bases de datos ClamAV (`.cvd`/`.ndb`/`.hdb`/`.ldb`)
- **Análisis heurístico** — detección de comportamiento sospechoso en ELF, PE (Windows) y Mach-O (macOS)
- **Análisis cloud** — consultas a VirusTotal, MalwareBazaar y CIRCL Hashlookup
- **Entorno aislado** — ejecución de archivos sospechosos en burbuja Bubblewrap + monitoreo con strace
- **Protección en tiempo real** — vigilancia con inotify del sistema de archivos
- **Análisis de procesos** — monitoreo y verificación de procesos en ejecución

---

## 2. Interfaz y Navegación

La interfaz se divide en:

- **Barra lateral** (izquierda, 200px) — acceso a las 10 secciones principales
- **Área de contenido** — muestra la página seleccionada
- **Icono de bandeja** (system tray) — acceso rápido desde el panel del sistema
- **Campana de notificaciones** (arriba del área de contenido) — agrupa todas las alertas (amenazas, anomalías de red, resultados de actualización) en un popup. Cada notificación puede descartarse; las anomalías de proceso pueden marcarse como seguras directamente desde el popup.

### Barra lateral

| Ícono | Sección | Descripción |
|-------|---------|-------------|
| 🏠 | Dashboard | Panel con estado de protección, estadísticas, escudos y complementos |
| 📊 | Scan Dashboard | Centro de control de escaneos: activos, en cola e historial |
| 🔍 | Scanner | Iniciar escaneos rápido, completo, personalizado o de procesos |
| 🛡️ | Protection | Configurar capas de protección |
| 🔧 | Tools | Herramientas: cuarentena, lista blanca, análisis cloud batch, inteligencia de amenazas |
| 🌐 | Network | Monitor de conexiones de red en vivo |
| 📦 | Sandbox | Resultados de análisis en entorno aislado |
| 📋 | Logs | Registro de actividad general, escaneos y amenazas |
| ⚙️ | Settings | Configuración general |
| ℹ️ | About | Información del programa y créditos |

### Indicadores visuales (badges)

Un **punto de color** junto a un elemento de la barra lateral indica atención necesaria:

| Posición | Sección | Significado |
|----------|---------|-------------|
| 1 | Scan Dashboard | Escaneo en progreso |
| 3 | Protection | Protección en tiempo real desactivada |
| 4 | Tools | Archivos en cuarentena |
| 5 | Network | Anomalías de red detectadas |
| 7 | Logs | Nuevas amenazas registradas |

---

## 3. Dashboard

El panel principal muestra el estado general de protección.

### Estado de Protección

- **"You Are Protected"** (verde) — protección en tiempo real activa
- **"System At Risk"** (rojo) — protección desactivada

### Puntaje de Protección (0–100%)

Calculado como:

| Factor | Puntos |
|--------|--------|
| Protección en tiempo real | 35 |
| Monitoreo de procesos | 25 |
| Análisis heurístico | 20 |
| Protección cloud | 10 |
| Base de datos actualizada | 10 |

- ≥ 80: 🟢 Verde
- ≥ 50: 🟡 Amarillo
- < 50: 🔴 Rojo

### Estadísticas (6 indicadores)

| Indicador | Descripción |
|-----------|-------------|
| **SCANS** | Total de escaneos realizados |
| **THREATS** | Amenazas detectadas |
| **QUARANTINE** | Archivos en cuarentena |
| **SIGNATURES** | Total de firmas (locales + cloud) |
| **VIRUSTOTAL** | Estado de VT (✓ conectado / ✗ sin clave) + detecciones acumuladas |
| **MALWAREBAZAAR** | Estado de MB (✓ activo / ✗ pendiente) + detecciones acumuladas |

### Escudos (Shields) — 4 interruptores

| Escudo | Función |
|--------|---------|
| **Real-Time** | Protección en tiempo real vía inotify |
| **Process** | Monitoreo de nuevos procesos |
| **Heuristic** | Análisis heurístico de comportamiento |
| **Cloud** | Consultas a servicios cloud (muestra estado contextual: PROTECTED / NO API KEY / LIMITED / OFF) |

Clic en cualquier escudo lo activa/desactiva.

### Personalización de secciones

Cada sección del Dashboard (Escudos, Complementos, etc.) puede ocultarse o mostrarse desde el menú de engranaje (⚙️) en la esquina superior derecha. Al ocultar una sección, su cabecera también desaparece.

### Complementos de Navegador

Muestra el estado de las extensiones para Chrome, Firefox y Thunderbird, con contadores de archivos detectados y bloqueados.

---

## 4. Escaneos

### Tipos de Escaneo

| Tipo | Código | Descripción |
|------|--------|-------------|
| **Quick** | 1 | Escanea el directorio home del usuario. No recursivo. |
| **Full** | 2 | Escaneo recursivo profundo de un dispositivo de almacenamiento. Incluye archivos comprimidos. |
| **Custom** | 3 | El usuario selecciona una carpeta o archivo específico. Recursivo si es directorio. |
| **Active Processes** | 4 | Escanea todos los procesos en ejecución (desde /proc). |

### Ciclo de Escaneo

1. **Cola de escaneo** — los escaneos se serializan: si uno ya está corriendo, los siguientes se encolan
2. **Análisis local** — verificación de hash contra base de datos de firmas
3. **Análisis de contenido** — búsqueda de patrones con motor Aho-Corasick
4. **Análisis heurístico** — detección de comportamiento sospechoso
5. **Cache cloud** — verificación en caché local de resultados cloud previos (sin conexión HTTP)
6. **Escaneo de archivos comprimidos** — ZIP, TAR, GZ, 7Z, RAR, ISO, DOCX/XLSX/PPTX
7. **Reporte** — muestra resultados con opciones a tomar

### Línea base de integridad (Process Scan)

Durante el escaneo de procesos activos, binarios del sistema con hash conocido (SHA-256) en la base de integridad se saltan la verificación cloud redundante. Si el hash del archivo real no coincide con el registrado, se emite una alerta de violación de integridad (posible suplantación o modificación maliciosa).

### Marcar como Seguro (Mark as Safe)

En la página **Logs**, cualquier entrada de amenaza (genLog, scanLog, threatLog) admite clic derecho → **"Mark as Safe"**. Esto agrega el proceso a la lista blanca para suprimir futuras detecciones.

### Conteo unificado de firmas

Las firmas se muestran como `locales + cloud = total` en todas las vistas (Dashboard, actualización, registro de inicio), reflejando la misma desglose que el panel de estadísticas.

### Gestión de Escaneos

- **Cancelar** — detiene el escaneo actual
- **Pausar/Reanudar** — pausa y reanuda el escaneo actual
- **Historial** — los escaneos previos quedan registrados en la base de datos

---

## 5. Protección

### Protección en Tiempo Real (`RealTimeProtector`)

Vigila el sistema de archivos usando **inotify** de Linux. Cuando se accede a un archivo en un dispositivo USB:

1. Calcula hash SHA-256
2. Verifica lista blanca
3. Verifica caché de escaneo (TTL 5 min)
4. Filtra por extensiones peligrosas
5. Detecta amenaza → sella el archivo (renombra a `.BLOCKED`) o lo pone en cuarentena

### Monitoreo de Procesos (`ProcessMonitor`)

- Sondea `/proc` cada 10 segundos
- Detecta nuevos procesos (solo cambios, no el pool completo)
- Filtra procesos de usuario (en /home, /tmp, /media, etc.)
- Analiza el binario del proceso contra la base de datos, heurística y cloud
- Soporta terminación automática de procesos maliciosos

### Análisis Heurístico

Detección basada en comportamiento sospechoso:

- **Linux**: comandos destructivos (`rm -rf /`, fork bombs), descarga-y-ejecución, persistencia (cron, bashrc), escalada de privilegios, ofuscación (base64, eval, hex)
- **Windows**: PowerShell Invoke-Expression, modificaciones de registro, macros de Office, bins empaquetados (UPX)
- **macOS**: automatización AppleScript, launch agents
- **General**: alta entropía (umbral adaptativo 7.0–7.5), nombres de archivo engañosos, extensión falsa

Sensibilidad configurable: Baja (70), Media (50, predeterminada), Alta (30)

---

## 6. Análisis Cloud

### Cómo funciona

Entropy-AV puede consultar **tres servicios cloud** para verificar archivos sospechosos:

| Servicio | API Key | Límite | Uso |
|----------|---------|--------|-----|
| **VirusTotal** | Requerida (gratis) | 4 req/min (free) | Consulta `/api/v3/files/{hash}` |
| **MalwareBazaar** | No requiere | 1 req/1.2s | Consulta `bazaar.abuse.ch/api/v1/` |
| **CIRCL Hashlookup** | No requiere | Ilimitado | Consulta pública `hashlookup.circl.lu` |

### Cache local

Todos los resultados se almacenan en una base de datos SQLite (`~/.local/share/Entropy-AV/cloud_cache.db`) con validez de **24 horas**. Esto significa:

- **Durante escaneos normales**: solo se consulta la caché (sin conexiones HTTP) — rápido y no consume cuota
- **Análisis dedicado**: se realizan conexiones HTTP reales respetando los límites

### Cloud Batch Scan (en Tools)

Permite enviar múltiples archivos al análisis cloud manualmente:

1. **Add Files** / **Add Folder** — seleccionar archivos
2. **Start Analysis** — inicia el análisis en cola
3. **Resultados en vivo** — tabla con Estado (Checking/Clean/Detected), Source y Threat Name
4. **Start de la cola**: los archivos detectados quedan cacheados por 24h

### Consulta Individual (en Threat Intelligence)

- **MalwareBazaar**: buscar un hash específico
- **VirusTotal**: requiere API key, busca hash y muestra detecciones por motor
- **CIRCL Hashlookup**: busca hash SHA256 en el repositorio público de CIRCL

### Dashboard — Estado Cloud

El escudo Cloud en el Dashboard muestra:

| Estado | Significado |
|--------|-------------|
| **🟢 PROTECTED** | Cloud activo + API key configurada + MB funcionando |
| **🟡 NO API KEY** | Cloud activo + falta clave de VirusTotal |
| **🟡 LIMITED** | Cloud activo + MB nunca respondió |
| **⚫ OFF** | Cloud desactivado |

---

## 7. Entorno Aislado (Sandbox)

### Requisitos

```
sudo apt install bubblewrap strace   # Debian/Ubuntu
sudo dnf install bubblewrap strace   # Fedora
sudo pacman -S bubblewrap strace     # Arch
```

### Cómo funciona

1. Copia el archivo a un directorio temporal
2. Lo ejecuta dentro de **Bubblewrap (bwrap)** con restricciones severas:
   - Sistema de archivos de solo lectura (`/usr`, `/lib`, `/etc`)
   - Sin acceso a red (`--unshare-net`)
   - Sin comunicación entre procesos (`--unshare-ipc`)
   - Namespace de PID aislado (`--unshare-pid`)
   - `/tmp`, `/home`, `/var`, `/run` montados como tmpfs (vacíos)
3. Todo el proceso se monitoriza con **strace** para capturar llamadas al sistema
4. Se genera un reporte detallado

### Reporte del Sandbox

| Dato | Descripción |
|------|-------------|
| Files accessed | Archivos que el programa intentó abrir |
| Network attempts | Intentos de conexión de red |
| Processes spawned | Procesos hijos creados |
| Signals | Señales enviadas/recibidas |
| Write operations | Archivos que intentó escribir |
| Exit code | Código de salida |
| Timed out | Si excedió el límite de tiempo |

### Activación

- **Al finalizar un escaneo**: seleccionar "Run in Sandbox" en el diálogo de resultados
- **Desde Cuarentena**: botón "Sandbox" en cada elemento
- **Batch**: hasta 20 archivos en secuencia (cada uno en su propio entorno aislado)
- **CLI**: `entropy-av --sandbox-file <ruta>`

---

## 8. Herramientas

### Cuarentena

Los archivos detectados como amenazas se pueden enviar a cuarentena. Desde la ventana de cuarentena:

| Acción | Descripción |
|--------|-------------|
| **Restore** | Restaura el archivo a su ubicación original |
| **Delete** | Elimina el archivo permanentemente |
| **Sandbox** | Analiza el archivo en el entorno aislado |
| **Clear All** | Vacía toda la cuarentena |

### Lista Blanca (Whitelist)

Archivos y carpetas que serán ignorados por todos los escaneos y la protección en tiempo real.

- **Add** — seleccionar carpeta
- **Remove** — quitar de la lista blanca

### Reparar Unidad

Ejecuta `chkdsk` en la unidad seleccionada (Windows, para unidades montadas con sistema de archivos NTFS/FAT).

### Extensiones de Navegador

- **Chrome/Chromium** — escanea descargas e interfiere URLs sospechosas
- **Firefox** — escanea descargas + intercepción de peticiones web
- **Thunderbird** — escanea adjuntos de correo y detecta phishing

Cada extensión muestra "Installed" o "Not installed" y al hacer clic muestra instrucciones de instalación.

---

## 9. Monitor de Red

Muestra en tiempo real todas las conexiones TCP y UDP del sistema.

### Columnas de la tabla

| Columna | Descripción |
|---------|-------------|
| Process (PID) | Nombre del proceso y su ID |
| Protocol | TCP o UDP |
| Local Address | Dirección y puerto local |
| Port | Puerto local |
| Remote Address | Dirección y puerto remoto |
| Port | Puerto remoto |
| State | Estado (ESTAB, LISTEN, TIME_WAIT, etc.) |
| Info | Información adicional (Trusted, Suspicious, o en blanco) |

### Filtros

- **Protocolo**: All / TCP / UDP
- **Estado**: All / ESTAB / LISTEN / TIME_WAIT / CLOSE_WAIT / SYN_SENT
- **Búsqueda**: por nombre de proceso, IP o puerto

### Clasificación

Las conexiones se marcan como **"Suspicious"** si:

- El proceso no está en la lista blanca
- Conecta a direcciones externas no-DNS
- Usa puertos de alto riesgo (Telnet, RDP, SMB, IRC, etc.)
- Conexión SSH saliente

### Menú contextual (clic derecho)

- **Copy Details** — copia la fila al portapapeles
- **Whitelist Process** — agrega/quita el proceso de la lista blanca
- **Kill Process** — envía SIGKILL al proceso

### Detección de conexiones excesivas

El monitor de red rastrea el número de conexiones concurrentes por proceso. Si un proceso acumula **15 o más conexiones activas simultáneas**, se genera automáticamente una alerta `ExcessiveConnections` que aparece en el centro de notificaciones y en el panel de anomalías de red.

---

## 10. Monitoreo de Procesos

### Detección de Procesos Nuevos

El monitor de procesos (`ProcessMonitor`) corre en segundo plano y:

1. Cada 10 segundos enumera los procesos en `/proc`
2. Detecta solo procesos nuevos (diferencia con el estado anterior)
3. Analiza el ejecutable del proceso contra:
   - Base de datos de firmas
   - Base de conocimientos de procesos (PKB)
   - Heurística
   - Caché cloud (resultados previos)

### Base de Conocimientos de Procesos (PKB)

- Mantiene una lista de hashes confiables de procesos legítimos del sistema
- Contiene cientos de entradas predefinidas para procesos Linux comunes
- Puede verificar procesos contra VirusTotal (si hay API key configurada)
- Soporta exportación/importación de la lista blanca

### Notificaciones Interactivas

Cuando se detecta un proceso malicioso, se puede mostrar un diálogo con opciones:

- **Terminate** — mata el proceso inmediatamente
- **Whitelist** — agrega a la lista blanca
- **Ignore** — cierra la notificación

Configurable en Ajustes → Notificaciones.

---

## 11. Extensiones de Navegador

Las extensiones permiten escanear descargas y enlaces desde el navegador.

### Instalación

Desde Tools → hacer clic en la tarjeta del navegador → seguir las instrucciones.

### Extensiones disponibles

| Navegador | Archivo | Funcionalidad |
|-----------|---------|---------------|
| **Chrome/Chromium** | `extensions/chrome/` | Escanea descargas automáticamente, detecta URLs sospechosas, muestra notificaciones en el icono |
| **Firefox** | `extensions/firefox/` | Mismo que Chrome + intercepción de peticiones web |
| **Thunderbird** | `extensions/thunderbird/` | Escanea adjuntos de correo, detecta phishing |

### Funcionamiento

1. Cuando descargás un archivo, la extensión lo detecta
2. Envía la ruta al host nativo de Entropy-AV
3. El host escanea el archivo y devuelve el resultado
4. Si es una amenaza, la extensión cancela la descarga y la elimina
5. El icono del navegador muestra un contador de amenazas

### Host de Mensajería Nativa

El host (`NativeMessagingHost`) se comunica con el navegador a través del protocolo estándar de mensajería nativa de Chromium/Firefox, usando `stdin`/`stdout` con prefijo de longitud de 4 bytes.

---

## 12. Dispositivos USB

### Detección Automática

Usando **libudev**, Entropy-AV detecta:

- **Inserción** de dispositivos USB → notificación + opción de escanear
- **Extracción** → limpieza de recursos

### Escaneo Automático de USB

Si está habilitado, al insertar un USB:

1. Detecta el punto de montaje (vía `/proc/mounts`)
2. Inicia un escaneo con el tipo configurado (Quick o Full)
3. Activa la protección en tiempo real en ese punto de montaje

### Gestión Manual

En la página Scanner:

- **Lista de dispositivos**: muestra dispositivos de almacenamiento conectados con su estado de montaje
- **Mount/Unmount**: montar o desmontar usando `udisksctl`
- **Power-off**: apagar un dispositivo USB de forma segura
- **Scan**: escanear un dispositivo específico
- **Extract**: extraer archivos del dispositivo

### Protección en Tiempo Real en USB

Cuando un USB está montado y la protección en tiempo real está activa:

- Se vigila el punto de montaje con inotify
- Cada archivo nuevo o modificado se escanea automáticamente
- Si se detecta una amenaza, el archivo se sella (renombrado a `.BLOCKED`)

---

## 13. Configuración

### Apariencia

| Opción | Valores | Descripción |
|--------|---------|-------------|
| Language | English, Español, Português | Idioma de la interfaz |
| Theme | System, Dark, Light, Dark AMOLED, Light AMOLED | Tema visual |

### Actualizaciones

| Opción | Descripción |
|--------|-------------|
| Download main.cvd | Descarga la base de datos principal (~250MB) |
| Download daily.cvd | Descarga la base de datos diaria (~50MB) |
| Download mirrors | Lista de servidores espejo para descarga |
| Local file update | Seleccionar archivo `.cvd` o `.ndb` desde el disco |
| Enable automatic updates | Actualizaciones automáticas en segundo plano |
| Check interval | Cada 6h / 12h / 24h / 48h / Semanal |
| Check Now | Forzar verificación de actualizaciones |

### Servicios Cloud

| Opción | Descripción |
|--------|-------------|
| VirusTotal API Key | Clave opcional para consultas a VirusTotal |
| Update EntropyCloud DB | Descarga firmas cloud desde `entropy-av-security.net` |
| Enable Cloud Scanning | Activador general de todas las funciones cloud |

### Sensibilidad Heurística

| Nivel | Umbral | Descripción |
|-------|--------|-------------|
| Low | 70 | Menos falsos positivos |
| Medium | 50 | Balanceado (predeterminado) |
| High | 30 | Más detecciones |

### Otras Opciones

| Opción | Default | Descripción |
|--------|---------|-------------|
| Auto-scan on access | On | Escanear archivos al accederlos |
| Scan type for auto-scan | Quick | Quick o Deep para auto-scan |
| Real-time protection | On | Protección en tiempo real |
| Scan on open | On | Escanear al abrir |
| Scan on create | On | Escanear al crear |
| Max file size (MB) | 100 | Tamaño máximo para escaneo en tiempo real |
| Process monitoring | On | Monitoreo de procesos |
| Auto-terminate processes | Off | Matar automáticamente procesos maliciosos |
| Interactive notifications | On | Diálogo interactivo para amenazas de procesos |
| History retention | 30 días | Retención del historial de escaneos |
| Heuristic analysis | On | Análisis heurístico |
| Auto-update interval | 24h | Intervalo entre actualizaciones automáticas |

---

## 14. Línea de Comandos

### Opciones

```
entropy-av --scan-file <ruta>
```

Escanea un archivo o carpeta desde la terminal. Muestra resultados en stdout con barra de progreso (zenity si está disponible) y notificación al finalizar.

```
entropy-av --sandbox-file <ruta>
```

Analiza un archivo en el entorno aislado y muestra el reporte en stdout.

```
entropy-av --native-host
```

Inicia el host de mensajería nativa para extensiones de navegador. Lee JSON de stdin con prefijo de 4 bytes y escribe respuestas a stdout.

### Integración con el Gestor de Archivos

Al hacer clic derecho sobre un archivo en Nautilus, Nemo o Dolphin:

- **"Analyze with Entropy-AV"** → escanea el archivo
- **"Open in Entropy-AV Sandbox"** → analiza en sandbox (Dolphin)

### Instancia Única

Solo una instancia de la GUI puede ejecutarse. Si ya está abierta, los CLI `--scan-file` se comunican vía socket IPC y encolan el escaneo en la ventana existente.

---

## 15. Preguntas Frecuentes

### ¿Cómo obtengo una API key de VirusTotal?

1. Crear cuenta gratis en [virustotal.com](https://www.virustotal.com)
2. Ir a tu perfil → API Key
3. Copiar la clave y pegarla en Settings → Cloud Services → VirusTotal API Key

La clave gratuita permite 500 consultas por día y 4 por minuto.

### ¿Qué hago si un archivo es falso positivo?

1. Agregar el archivo o carpeta a la lista blanca (Tools → Whitelist)
2. Reportarlo en el repositorio del proyecto

### ¿El sandbox ejecuta realmente el archivo?

Sí, pero en un entorno extremadamente restringido: sin acceso a red, sin acceso a datos del usuario, con montajes de solo lectura. Todo lo que intente hacer es monitorizado por strace y reportado. Si no tenés instalados `bwrap` y `strace`, el sandbox te mostrará instrucciones de instalación.

### ¿Por qué no se ven resultados cloud en el escaneo normal?

Por diseño. Durante escaneos de carpetas, solo se consulta la **caché local** de resultados cloud previos (válida 24h). Para consultas cloud en vivo, usá **Cloud Batch Scan** en Tools. Esto evita consumir la cuota gratuita de VirusTotal sin necesidad.

### ¿Cómo actualizo la base de datos de firmas?

La aplicación puede actualizarse automáticamente cada 6/12/24/48 horas o semanalmente. También podés:

- Ir a Settings → Updates → Download main.cvd o daily.cvd
- Usar "Local file update" para cargar un archivo manual
- Hacer clic en "Check Now" para forzar la verificación

### ¿Los escaneos de procesos consumen muchos recursos?

No. El monitor de procesos solo detecta **procesos nuevos** (diferencia con el estado anterior cada 10 segundos), no analiza todo el pool en cada ciclo. El análisis individual de cada binario es rápido (hash lookup + caché).

### ¿Cómo sé si la protección en tiempo real está funcionando?

En el Dashboard, el escudo **Real-Time** debe mostrar **ON** y el estado general debe decir **"You Are Protected"** en verde.

### ¿Puedo usar Entropy-AV sin interfaz gráfica?

Sí, con `--scan-file` para escanear y `--sandbox-file` para sandbox desde la terminal. El modo `--native-host` permite integración con navegadores sin GUI.

---

© 2026 Entropy-AV. Basado en firmas ClamAV (GPLv2). Bubblewrap (GPLv2). Este programa es software libre.
