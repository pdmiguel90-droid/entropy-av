# Análisis de Heurística - Entropy AV

## 📊 Estado Actual de la Implementación

### Heurísticas Implementadas (runHeuristics en Scanner.cpp)

#### A. **Extension Mismatch** (Detección de archivos disfrazados)
```cpp
// Detecta ejecutables con extensión de imagen/documento
if (actualType.name().contains("executable")) {
    if (extension == "jpg" || extension == "pdf" || extension == "txt") {
        return "Heuristic.ExtensionMismatch.SpoofedFile";
    }
}
```

**Problemas Identificados:**
- ❌ **Falsos positivos en Linux**: Scripts `.sh`, binarios ELF sin extensión
- ❌ **No considera contextos válidos**: Renombrado intencional de archivos
- ❌ **Falta verificación de magic bytes específicos de Linux**

#### B. **High Entropy** (Detección de malware empaquetado/cifrado)
```cpp
double entropy = calculateEntropy(content);
if (entropy > 7.8 && (actualType.name().contains("executable"))) {
    return "Heuristic.SuspiciousPacker.HighEntropy";
}
```

**Problemas Identificados:**
- ❌ **Umbral muy alto (7.8)**: Solo detecta casos extremos
- ❌ **Falsos negativos**: Malware real usa entropía 7.0-7.5
- ❌ **Falsos positivos en Linux**: Binarios ELF comprimidos (UPX legítimo)

#### C. **Heuristic Patterns** (Patrones sospechosos)
```cpp
if (content.contains("\xEB\xFE") ||           // Salto infinito
    content.contains("powershell") ||
    content.contains("cmd.exe") ||
    content.contains("WScript.Shell")) {
    return "Heuristic.SuspiciousScript.ShellExecution";
}
```

**Problemas Identificados:**
- ❌ **100% orientado a Windows**: PowerShell, cmd.exe, WScript
- ❌ **Falsos positivos en Linux**: Scripts bash legítimos con saltos
- ❌ **No detecta comandos Linux sospechosos**: `/bin/sh`, `wget`, `curl`, `chmod +x`

---

## 🚨 Problemas Críticos Multi-Sistema

### 1. **Sesgo Windows-Céntrico**
| Heurística | Windows | Linux | macOS |
|------------|---------|-------|-------|
| PowerShell | ✅ Detecta | ❌ Falso positivo | ❌ Falso positivo |
| cmd.exe | ✅ Detecta | ❌ Irrelevante | ❌ Irrelevante |
| WScript | ✅ Detecta | ❌ No existe | ❌ No existe |
| ELF binaries | ❌ No detecta | ❌ Falso positivo | ❌ Falso positivo |
| Bash scripts | ❌ No detecta | ⚠️ Parcial | ⚠️ Parcial |

### 2. **Falta de Contexto del Sistema Operativo**
```cpp
// Problema: No hay verificación del SO actual
QString extension = fileInfo.suffix().toLower();
// .exe en Windows = normal
// .exe en Linux = sospechoso (Wine o malware)
```

### 3. **Base de Datos de Firmas Limitada**
- `signatures.json` está vacío
- No hay firmas específicas para Linux/ELF
- Dependencia total de ClamAV (mayormente Windows)

---

## 💡 Mejoras Recomendadas

### 1. **Detección de Sistema Operativo**

```cpp
// En Scanner.hpp
enum class TargetOS {
    Windows,
    Linux,
    macOS,
    Unknown
};

// En Scanner.cpp
TargetOS Scanner::detectTargetOS(const QString &filePath, const QByteArray &content) {
    // Check magic bytes
    if (content.startsWith("\x7FELF")) return TargetOS::Linux;
    if (content.startsWith("\x4D\x5A")) return TargetOS::Windows;  // MZ
    if (content.startsWith("\xCA\xFE\xBA\xBE") || 
        content.startsWith("\xCF\xFA\xED\xFE")) return TargetOS::macOS;
    
    // Check extension context
    QFileInfo fi(filePath);
    if (fi.suffix() == "exe" && QSysInfo::kernelType() == "linux") {
        return TargetOS::Windows;  // Executable for Wine = suspicious on Linux
    }
    
    return TargetOS::Unknown;
}
```

### 2. **Heurísticas Específicas para Linux**

```cpp
QString Scanner::runLinuxHeuristics(const QString &filePath, const QByteArray &content) {
    QFileInfo fi(filePath);
    
    // A. Scripts con shebang sospechoso
    if (content.startsWith("#!/bin/bash") || content.startsWith("#!/bin/sh")) {
        if (content.contains("rm -rf /") ||
            content.contains("chmod 777") ||
            content.contains("wget") && content.contains("/tmp") ||
            content.contains("curl") && content.contains("|") && content.contains("sh")) {
            return "Heuristic.Linux.SuspiciousScript.Destructive";
        }
    }
    
    // B. Binarios ELF en ubicaciones sospechosas
    if (content.startsWith("\x7FELF")) {
        if (!filePath.startsWith("/usr/") && 
            !filePath.startsWith("/bin/") &&
            !filePath.startsWith("/opt/")) {
            
            // ELF en /tmp, /home, /media = sospechoso
            if (filePath.startsWith("/tmp/") || 
                filePath.startsWith("/home/") ||
                filePath.startsWith("/media/")) {
                return "Heuristic.Linux.ELF.SuspiciousLocation";
            }
        }
    }
    
    // C. Scripts con ofuscación
    if (content.contains("base64 -d") ||
        content.contains("eval $(") ||
        content.contains("$(curl") ||
        content.contains("$(wget")) {
        return "Heuristic.Linux.ObfuscatedScript";
    }
    
    // D. Persistencia sospechosa
    if (content.contains(".bashrc") ||
        content.contains(".profile") ||
        content.contains("crontab") ||
        content.contains("systemctl") && content.contains("--user")) {
        return "Heuristic.Linux.SuspiciousPersistence";
    }
    
    return QString();
}
```

### 3. **Heurísticas Específicas para macOS**

```cpp
QString Scanner::runMacOSHeuristics(const QString &filePath, const QByteArray &content) {
    QFileInfo fi(fi);
    
    // A. Aplicaciones .app sospechosas
    if (filePath.endsWith(".app/Contents/MacOS/")) {
        // Verificar si el binario principal coincide con el nombre de la app
        QString appName = filePath.section(".app/", 0, 0).section("/", -1);
        QString binaryName = fi.fileName();
        if (appName != binaryName) {
            return "Heuristic.macOS.AppBundle.Mismatch";
        }
    }
    
    // B. Scripts AppleScript/JavaScript sospechosos
    if (content.contains("osascript") ||
        content.contains("NSAppleScript") ||
        content.contains("do shell script")) {
        if (content.contains("sudo") ||
            content.contains("password") ||
            content.contains("security")) {
            return "Heuristic.macOS.SuspiciousAppleScript";
        }
    }
    
    // C. LaunchAgents/LaunchDaemons sospechosos
    if (filePath.contains("LaunchAgents") || filePath.contains("LaunchDaemons")) {
        if (content.contains("RunAtLoad") && content.contains("/tmp/")) {
            return "Heuristic.macOS.SuspiciousLaunchItem";
        }
    }
    
    return QString();
}
```

### 4. **Mejora de Detección de Entropía**

```cpp
QString Scanner::runHeuristics(const QString &filePath, const QByteArray &content) {
    TargetOS targetOS = detectTargetOS(filePath, content);
    
    // A. Extension Mismatch (mejorado)
    QMimeDatabase mimeDb;
    QMimeType actualType = mimeDb.mimeTypeForData(content);
    QFileInfo fileInfo(filePath);
    QString extension = fileInfo.suffix().toLower();
    
    // Context-aware extension checking
    if (actualType.name().contains("executable")) {
        if (targetOS == TargetOS::Linux && extension == "elf") {
            // Normal en Linux
        } else if (targetOS == TargetOS::Linux && 
                   (extension == "jpg" || extension == "pdf" || extension == "txt")) {
            return "Heuristic.ExtensionMismatch.SpoofedFile";
        }
    }
    
    // B. Entropía adaptativa por tipo de archivo
    double entropy = calculateEntropy(content);
    double entropyThreshold = 7.5;  // Base threshold
    
    // Ajustar umbral según tipo de archivo
    if (extension == "exe" || extension == "dll") {
        entropyThreshold = 7.2;  // Windows executables suelen tener más entropía
    } else if (content.startsWith("\x7FELF")) {
        entropyThreshold = 7.4;  // ELF pueden tener secciones comprimidas legítimas
    }
    
    if (entropy > entropyThreshold && content.size() > 1024 * 1024) {
        // Solo alertar si es > 1MB (reduce falsos positivos en archivos pequeños)
        return "Heuristic.SuspiciousPacker.HighEntropy";
    }
    
    // C. Heurísticas específicas por SO
    if (targetOS == TargetOS::Linux) {
        QString linuxResult = runLinuxHeuristics(filePath, content);
        if (!linuxResult.isEmpty()) return linuxResult;
    }
    
    if (targetOS == TargetOS::macOS) {
        QString macOSResult = runMacOSHeuristics(filePath, content);
        if (!macOSResult.isEmpty()) return macOSResult;
    }
    
    // D. Patrones sospechosos (mejorados)
    if (content.contains("\xEB\xFE")) {  // Infinite loop
        // Solo alertar en archivos que parecen scripts o ejecutables
        if (actualType.name().contains("executable") ||
            actualType.name().contains("script") ||
            extension == "sh" || extension == "bat" || extension == "cmd") {
            return "Heuristic.SuspiciousCode.InfiniteLoop";
        }
    }
    
    // E. Comandos PowerShell (solo si es relevante)
    if (content.contains("powershell") || content.contains("Invoke-Expression")) {
        // En Linux, PowerShell es sospechoso a menos que esté en /opt/powershell
        if (targetOS == TargetOS::Linux && !filePath.contains("powershell")) {
            return "Heuristic.CrossPlatform.PowerShell";
        }
    }
    
    return QString();
}
```

### 5. **Sistema de Puntuación de Riesgo (Risk Scoring)**

```cpp
struct HeuristicResult {
    QString threatName;
    int riskScore;  // 0-100
    QStringList reasons;
};

HeuristicResult Scanner::calculateRiskScore(const QString &filePath, const QByteArray &content) {
    HeuristicResult result;
    result.riskScore = 0;
    
    // Factores que incrementan el riesgo
    if (filePath.startsWith("/tmp/")) result.riskScore += 20;
    if (filePath.startsWith("/media/")) result.riskScore += 15;  // USB
    if (filePath.startsWith("/home/") && !filePath.contains("/bin/")) result.riskScore += 10;
    
    if (content.startsWith("\x7FELF") && filePath.suffix() == "txt") result.riskScore += 40;
    if (calculateEntropy(content) > 7.5) result.riskScore += 25;
    
    if (content.contains("wget") && content.contains("|") && content.contains("sh")) {
        result.riskScore += 35;
        result.reasons << "Pipe to shell";
    }
    
    // Umbrales de decisión
    if (result.riskScore >= 70) {
        result.threatName = "Heuristic.HighRisk.Score" + QString::number(result.riskScore);
    } else if (result.riskScore >= 50) {
        result.threatName = "Heuristic.MediumRisk.Score" + QString::number(result.riskScore);
    } else if (result.riskScore >= 30) {
        result.threatName = "Heuristic.LowRisk.Score" + QString::number(result.riskScore);
    }
    
    return result;
}
```

### 6. **Whitelist Inteligente por Contexto**

```cpp
// En runHeuristics, antes de reportar:
if (ProcessKnowledgeBase::instance().isTrustedHash(hash)) {
    return QString();  // Confianza total
}

// Whitelist por ubicación
if (filePath.startsWith("/usr/bin/") ||
    filePath.startsWith("/usr/lib/") ||
    filePath.startsWith("/bin/") ||
    filePath.startsWith("/sbin/")) {
    // Binarios del sistema = menor sensibilidad heurística
    if (riskScore < 60) {
        return QString();  // No alertar por riesgos bajos en sistema
    }
}

// Whitelist por usuario
if (SettingsManager::instance().getHeuristicSensitivity() == "low") {
    if (riskScore < 50) {
        return QString();
    }
}
```

---

## 📋 Lista de Tareas Prioritarias

### Alta Prioridad
- [ ] Implementar `detectTargetOS()` para contexto multi-sistema
- [ ] Añadir heurísticas específicas para Linux (scripts ELF, bash)
- [ ] Añadir heurísticas específicas para macOS (AppBundle, LaunchAgents)
- [ ] Implementar sistema de Risk Scoring (0-100)
- [ ] Reducir falsos positivos en extensiones legítimas de Linux

### Media Prioridad
- [ ] Mejorar umbral de entropía (adaptativo por tipo de archivo)
- [ ] Añadir whitelist inteligente por ubicación (/usr/bin, /bin)
- [ ] Detectar patrones de persistencia específicos por SO
- [ ] Añadir detección de ofuscación en scripts

### Baja Prioridad
- [ ] Integración con VirusTotal API para verificación online
- [ ] Machine learning para clasificación de falsos positivos
- [ ] Base de datos de hashes conocidos por distribución Linux

---

## 🎯 Conclusión

La heurística actual es **demasiado Windows-céntrica** y genera:
- **Falsos positivos** en Linux por detectar comandos bash como sospechosos
- **Falsos negativos** por no detectar patrones específicos de Linux/macOS
- **Problemas de contexto** al no considerar el SO donde se ejecuta

**Solución propuesta**: Implementar heurísticas específicas por SO con sistema de puntuación de riesgo contextual para reducir falsos positivos manteniendo alta detección de amenazas reales.
