# UsbGuardian (Entropy AV) — Project Context

## Overview
Antivirus/security tool for Linux with USB scanning, real-time protection, network monitoring, sandbox analysis, integrity baseline, and cloud signature lookups. Written in C++/Qt5 with QMake/CMake build system.

## Build & Run
- **Build dir**: `build/` (CMake)
- **Compile**: `cd build && make -j$(nproc)`
- **Binary**: `build/entropy-av`
- **Run**: `sudo ./build/entropy-av` (requires root for fanotify, process scanning, etc.)

## Technology Stack
- **UI**: Qt5 Widgets (QMainWindow, QStackedWidget, QSidebar with custom pixmap badges)
- **IPC**: QLocalSocket/QLocalServer (right-click → scan from file manager)
- **Real-time FS monitoring**: fanotify (FAN_CLASS_CONTENT or FAN_CLASS_NOTIF fallback)
- **Network monitoring**: `ss -tunap` polling via QProcess
- **Database**: SQLite via QSqlDatabase
- **Threading**: QThread (Scanner), QtConcurrent (background tasks), QAtomicInt for flags
- **Cloud**: CloudSignatureManager (MalwareBazaar, EntropyCloud), CloudScanner

## Core Architecture
- **main.cpp**: Everything wired here — signals/slots, scan queue, IPC server, all managers
- **Scanner** lives in `QThread scanThread`; all scan operations invoked via `QMetaObject::invokeMethod`
- **MainWindow** lives in main thread; owns sidebar, notifications, all pages
- **DeviceMonitor** runs in its own thread, calls back to main thread via QMetaObject::invokeMethod
- **RealTimeProtector** runs in main thread (QSocketNotifier); background checks via QtConcurrent

## Key Classes & Files
| File | Purpose |
|------|---------|
| `src/main.cpp` | App entry, wiring, scan queue, IPC server |
| `src/Scanner.cpp` | File/process scanning engine |
| `src/RealTimeProtector.cpp` | fanotify real-time protection |
| `src/NetworkMonitor.cpp` | `ss`-based connection monitoring |
| `src/gui/MainWindow.cpp` | Main UI window, sidebar, notifications |
| `src/gui/ScanDashboardPage.cpp` | Scan results dashboard, active scan detail dialog |
| `src/ProcessMonitor.cpp` | /proc-based process monitoring |
| `src/Sandbox.cpp` | bubblewrap sandbox + strace analysis |
| `src/IntegrityBaseline.cpp` | ELF hash baseline for system binaries |
| `src/SignatureDatabase.cpp` | ClamAV-compatible signature matching |
| `src/CloudSignatureManager.cpp` | Cloud hash lookups (MalwareBazaar/CIRCL/VT) |
| `src/SettingsManager.cpp` | QSettings wrapper with defaults |
| `src/WhitelistManager.cpp` | File whitelist management |
| `src/QuarantineManager.cpp` | Quarantine/unquarantine files |
| `src/UpdateManager.cpp` | Signature database updates |
| `src/ArpMonitor.cpp` | ARP spoofing detection |
| `src/PortScanDetector.cpp` | Port scan detection |
| `src/HeuristicLearner.cpp` | ML-based heuristic learning |

## Conventions
- **Code style**: Qt-style (lowerCamelCase for methods, m_ prefix for members), 2-space indentation
- **No comments** in code unless absolutely necessary
- **Headers**: SPDX license header on every file
- **Signals/slots**: Qt5 syntax (`connect(&sender, &Class::signal, &receiver, &Class::slot)`)
- **UI text**: Use `QObject::tr()` for user-visible strings

## Critical Context (DO NOT BREAK)

### Thread Safety Rules
1. `scanQueue` (QQueue) in main.cpp is protected by `QMutex scanQueueMutex` — always lock before access
2. `scanInProgress` is QAtomicInt with relaxed ordering (mutex provides sync)
3. Scanner's `m_isRunning`, `m_abortRequested`, `m_paused` are `std::atomic<bool>`
4. All `Scanner::scanPath` and `Scanner::scanAllProcesses` calls go through `QMetaObject::invokeMethod` (queued to scanThread)
5. `backgroundScan` in RealTimeProtector runs via QtConcurrent::run — use QMetaObject::invokeMethod for main-thread signal emission
6. No direct `delete` of QObjects across threads; use `deleteLater()`

### Sidebar Badges System
- `renderSidebarPixmap()` static function renders 26×26 pixmaps
- Badge: rounded-rect with radius `diam/3`, 1.5px white border
- Pulse timer (`m_badgePulseTimer`, 700ms) alternates 10px ↔ 12px
- Badge 7 (Logs) clears on Clear All notifications and on navigating to Logs page
- Tracked via `m_sidebarBadges` (QSet<int>)
- Notification bell icon: QPainter-painted, 16×16 QLabel at offset (14, -2)

### NetworkMonitor
- `m_processConnCount` cleared every refresh, single increment per connection
- ExcessiveConnections threshold: 15
- Whitelisted processes skip excessive connections check (`isWhitelisted`)
- `isWhitelisted` = `isProcessKnown || m_knownProcesses.contains`
- Unknown processes `continue` after Alert 1 (UnexpectedProcess); only known processes reach Alerts 2-4
- `verifyProcessAsync` runs in thread pool, calls back to main thread via QMetaObject::invokeMethod

### RealTimeProtector
- Extension filter removed — ALL files are checked for scanning
- Background scan: computes full SHA256, checks CloudSignatureManager, updates cache on threat
- Cache cleanup every event batch (600s expiry)
- stop() closes fd BEFORE deleting QSocketNotifier
- FAN_OPEN_PERM on entire mount namespace (CAP_SYS_ADMIN required; falls back to FAN_CLASS_NOTIF)

### Scan Queue Protocol (main.cpp)
```
struct QueuedScan { int type; QString path; }
type=1: single file scan
type=2: recursive directory scan
type=3: quick scan
type=4: process scan (path ignored)
```
IPC message format: `scan:/path/to/file\n` (newline-terminated)

### Files Never Modified Without Explicit Request
- `HELP.md`, `README.md`, `LICENSE`

## Recent Fixes (v1.2.1)
1. **IPC scan double-invoke** — Removed direct `window.onScanStarted(path)` from IPC handler; scanner's signal drives flow
2. **ScanDashboardPage dedup** — `onScanStarted` skips duplicate active scans; `onScanComplete` guards empty
3. **Threat notifications** — Added `addNotification()` calls in threat handlers
4. **NetworkMonitor whitelist** — ExcessiveConnections checks `!isWhitelisted` before emitting
5. **Extension filter removed** — All files now scanned regardless of extension
6. **backgroundScan implemented** — Real hash check against CloudSignatureManager
7. **scanQueue thread safety** — QMutex protects all queue access
8. **IPC fragmentation** — Per-connection buffer with newline delimiting
9. **NetworkMonitor double increment** — Single count per connection, proper clear
10. **Scanner TOCTOU** — Atomic exchange for m_isRunning
11. **FollowSymlinks removed** — From Scanner and IntegrityBaseline iterators
12. **ProcessMonitor SIGTERM** — Graceful termination before SIGKILL
13. **Sandbox QTemporaryDir** — Replaced manual temp dir management
14. **Cloud threat timing** — virusFound only during active scan; cloudResultReady always
15. **Active scan detail dialog** — Live file list with auto-close on scan complete

### MIME Mismatch Detection (Disguised Executables)
- `calculateRiskScore` detects files whose MIME type (binary/script) doesn't match extension
- Binary disguised as image/document/audio/archive → +60 risk, `Heuristic.DisguisedExecutable`
- Script disguised as image/document/etc → +40 risk, `Heuristic.DisguisedScript`
- Executable content with unusual/custom extension → +25 risk
- Covers all `file(1)` binary MIME types (ELF, PE, sharedlib, object, archive) and script types (shell, python, perl, ruby, php)
- Uses `QMimeDatabase::mimeTypeForData(content)` for content-based detection (reads magic bytes)
- Integrated into the existing heuristic scoring pipeline; no separate module needed
- Works for files in Telegram/WhatsApp download dirs, /tmp, /home, USB mounts — anywhere the scanner runs

## Remaining Known Issues
- NetworkMonitor Alerts 2 (UnknownRemoteIp) and 4 (SuspiciousPort) unreachable for unknown processes (they `continue` after Alert 1); only reachable for known processes
- SignatureDatabase::loadPatterns — `lastFile` never updated in load loop (only DB loading fixed, pattern tagging still buggy)
- PID recycling race in ProcessMonitor::verifyProcessAsync and getExecutablePath
- IntegrityBaseline apt race on /usr/bin
