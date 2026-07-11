// SPDX-License-Identifier: GPL-3.0-or-later

#include "NetworkMonitor.hpp"
#include "CloudSignatureManager.hpp"
#include "IntegrityBaseline.hpp"
#include "ProcessMonitor.hpp"
#include "SettingsManager.hpp"
#include <QProcess>
#include <QRegularExpression>
#include <QCryptographicHash>
#include <QFile>
#include <QDebug>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QtConcurrent>

namespace {

qint64 getProcessStartTime(int pid) {
  QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
  if (!f.open(QIODevice::ReadOnly))
    return -1;
  QByteArray data = f.readAll();
  f.close();

  // Field 2 (comm) is in parentheses and may contain spaces/parens.
  // Find the last ')' and skip the following space.
  int lastParen = data.lastIndexOf(')');
  if (lastParen < 0)
    return -1;
  int pos = lastParen + 2; // skip ") "
  // Fields 3 through 21 precede field 22 (starttime).
  // We need to skip 19 more fields (fields 3-21 = 19 fields).
  int fieldCount = 0;
  while (pos < data.size() && fieldCount < 19) {
    if (data[pos] == ' ') {
      ++fieldCount;
    }
    ++pos;
  }
  if (fieldCount < 19)
    return -1;
  // pos now points at field 22 (starttime)
  return data.mid(pos).trimmed().toLongLong();
}

} // anonymous namespace

NetworkMonitor& NetworkMonitor::instance() {
    static NetworkMonitor s_instance;
    return s_instance;
}

NetworkMonitor::NetworkMonitor(QObject *parent) : QObject(parent), m_timer(new QTimer(this)) {
    connect(m_timer, &QTimer::timeout, this, &NetworkMonitor::refreshConnections);
    connect(&m_remotesCleanupTimer, &QTimer::timeout, this, &NetworkMonitor::cleanupStaleRemotes);
    m_remotesCleanupTimer.start(600000); // every 10 minutes

    // Seed known system processes that legitimately make network connections
    m_knownProcesses = {
        "firefox", "firefox-esr", "iceweasel", "mozilla",
        "chrome", "chromium", "chromium-browser",
        "brave", "brave-browser",
        "opera", "opera-stable",
        "edge", "microsoft-edge",
        "thunderbird", "evolution", "kmail",
        "webkit", "gvfsd", "dnsmasq",
        "apt", "apt-get", "dpkg", "snapd", "packagekitd",
        "systemd-resolved", "systemd-network", "NetworkManager",
        "dhclient", "dhcpcd", "avahi-daemon", "mdnsd",
        "ntpd", "chronyd", "systemd-timesyncd",
        "curl", "wget", "git", "ssh", "sftp",
        "dropbox", "megasync", "nextcloud",
        "telegram-desktop", "discord", "slack", "signal-desktop",
        "spotify", "vlc", "steam", "lutris",
        "java", "node", "npm", "pip",
        "docker", "containerd", "kubelet",
        "mysql", "postgres", "mongod", "redis-server",
        "nginx", "apache2", "httpd", "lighttpd",
        "sshd", "smtpd", "dovecot",
        "syncthing", "transmission-gtk", "qbittorrent",
        "zoom", "skype", "teamviewer",
        "flatpak", "fwupd", "boltd",
        "entropy-av", "entropy-av-update",
        "curl", "wget"
    };

    m_whitelistedRemotes = {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
        "208.67.222.222", "208.67.220.220", "9.9.9.9",
        "::1", "127.0.0.1", "0.0.0.0"
    };
}

NetworkMonitor::~NetworkMonitor() {
    stopMonitoring();
}

void NetworkMonitor::startMonitoring(int intervalMs) {
    if (!m_timer->isActive()) {
        loadWhitelist();
        m_timer->start(intervalMs);
        refreshConnections();
    }
}

void NetworkMonitor::stopMonitoring() {
    if (m_timer->isActive()) {
        m_timer->stop();
    }
}

void NetworkMonitor::addKnownProcess(const QString &processName) {
    m_knownProcesses.insert(processName);
}

void NetworkMonitor::addWhitelistedRemote(const QString &ip) {
    m_whitelistedRemotes.insert(ip);
}

void NetworkMonitor::loadWhitelist() {
    QStringList wl = SettingsManager::instance()
                         .getValue("network_whitelist", QStringList())
                         .toStringList();
    for (const QString &name : wl) {
        m_knownProcesses.insert(name);
    }
}

void NetworkMonitor::whitelistProcess(const QString &processName) {
    m_knownProcesses.insert(processName);
    auto &s = SettingsManager::instance();
    QStringList wl = s.getValue("network_whitelist", QStringList()).toStringList();
    if (!wl.contains(processName)) {
        wl.append(processName);
        s.setValue("network_whitelist", wl);
    }
}

void NetworkMonitor::clearAlertsForProcess(const QString &processName) {
    bool hadAnomalies = hasActiveAnomalies();
    m_recentAlerts.erase(
        std::remove_if(m_recentAlerts.begin(), m_recentAlerts.end(),
            [&](const AnomalyAlert &a) {
                return a.processName == processName &&
                       a.type != AnomalyAlert::CloudVerifiedMalicious;
            }),
        m_recentAlerts.end());
    if (hadAnomalies && !hasActiveAnomalies())
        emit anomaliesCleared();
}

void NetworkMonitor::unwhitelistProcess(const QString &processName) {
    m_knownProcesses.remove(processName);
    auto &s = SettingsManager::instance();
    QStringList wl = s.getValue("network_whitelist", QStringList()).toStringList();
    wl.removeAll(processName);
    s.setValue("network_whitelist", wl);
}

bool NetworkMonitor::isWhitelisted(const QString &processName) const {
    return isProcessKnown(processName) || m_knownProcesses.contains(processName);
}

bool NetworkMonitor::isProcessKnown(const QString &processName) const {
    if (m_knownProcesses.contains(processName))
        return true;
    for (const auto &known : m_knownProcesses) {
        if (processName.contains(known, Qt::CaseInsensitive) ||
            known.contains(processName, Qt::CaseInsensitive))
            return true;
    }
    return false;
}

void NetworkMonitor::refreshConnections() {
    QProcess process;
    process.start("ss", QStringList() << "-tunap");
    process.waitForFinished(2000);

    if (process.exitCode() != 0) {
        qWarning() << "Failed to run ss command";
        return;
    }

    QString output = process.readAllStandardOutput();
    QStringList lines = output.split('\n', Qt::SkipEmptyParts);

    QList<NetworkConnection> newConnections;

    for (int i = 1; i < lines.size(); ++i) {
        QString line = lines[i].simplified();
        QStringList parts = line.split(' ');

        if (parts.size() < 6) continue;

        NetworkConnection conn;
        conn.protocol = parts[0];

        int offset = 0;
        if (conn.protocol == "tcp" || conn.protocol == "udp") {
            if (parts[1].contains(QRegularExpression("^[A-Z]+$"))) {
                conn.state = parts[1];
                offset = 1;
            } else {
                conn.state = "UNKNOWN";
            }

            QString local = parts[3 + offset];
            QString remote = parts[4 + offset];

            int localColon = local.lastIndexOf(':');
            if (localColon != -1) {
                conn.localAddress = local.left(localColon);
                conn.localPort = local.mid(localColon + 1);
            }

            int remoteColon = remote.lastIndexOf(':');
            if (remoteColon != -1) {
                conn.remoteAddress = remote.left(remoteColon);
                conn.remotePort = remote.mid(remoteColon + 1);
            }

            if (parts.size() > 5 + offset) {
                QString processInfo = parts.mid(5 + offset).join(" ");
                QRegularExpression re("\"([^\"]+)\",pid=(\\d+)");
                QRegularExpressionMatch match = re.match(processInfo);
                if (match.hasMatch()) {
                    conn.processName = match.captured(1);
                    conn.pid = match.captured(2).toInt();
                } else {
                    conn.processName = "-";
                    conn.pid = 0;
                }
            } else {
                conn.processName = "-";
                conn.pid = 0;
            }

            newConnections.append(conn);
        }
    }

    m_connections = newConnections;
    m_processConnCount.clear();
    checkAnomalies(newConnections);
    emit connectionsUpdated(m_connections);
}

void NetworkMonitor::checkAnomalies(const QList<NetworkConnection> &newConns) {
    QDateTime now = QDateTime::currentDateTime();
    bool hadAnomalies = hasActiveAnomalies();

    // Collect processes seen in this refresh to detect stale alerts
    QSet<QString> seenProcesses;

    for (const auto &conn : newConns) {
        if (conn.processName == "-" || conn.processName.isEmpty()) continue;
        if (isLocalAddress(conn.remoteAddress)) continue;
        if (m_whitelistedRemotes.contains(conn.remoteAddress)) continue;

        seenProcesses.insert(conn.processName);

        // Track process-to-remote mappings
        auto &remotes = m_processRemotes[conn.processName];
        bool isNewRemote = !remotes.contains(conn.remoteAddress);
        remotes.insert(conn.remoteAddress);

        bool known = isProcessKnown(conn.processName);

        // Alert 1: Unexpected process making network connections
        if (!known) {
            // Dedup: check if we already have an alert for this process
            bool alreadyAlerted = false;
            for (const auto &a : m_recentAlerts) {
                if (a.processName == conn.processName &&
                    a.type == AnomalyAlert::UnexpectedProcess) {
                    alreadyAlerted = true;
                    break;
                }
            }
            if (!alreadyAlerted) {
                AnomalyAlert alert;
                alert.type = AnomalyAlert::UnexpectedProcess;
                alert.processName = conn.processName;
                alert.pid = conn.pid;
                alert.remoteIp = conn.remoteAddress;
                alert.remotePort = conn.remotePort.toInt();
                alert.description = QString("Unknown process '%1' (PID %2) connecting to %3:%4")
                    .arg(conn.processName).arg(conn.pid).arg(conn.remoteAddress).arg(conn.remotePort);
                alert.timestamp = now;
                m_recentAlerts.prepend(alert);
                if (m_recentAlerts.size() > 100) m_recentAlerts.removeLast();
                emit anomalyDetected(alert);
            }

            // Capture start time to detect PID recycling in async verification
            qint64 startTime = getProcessStartTime(conn.pid);

            // Launch automatic cloud + integrity verification
            verifyProcessAsync(conn.processName, conn.pid, startTime);
        }

        // Alert 2: Process connecting to a new remote IP it hasn't seen before
        if (isNewRemote && remotes.size() > 5) {
            bool alreadyAlerted = false;
            for (const auto &a : m_recentAlerts) {
                if (a.processName == conn.processName &&
                    a.remoteIp == conn.remoteAddress &&
                    a.type == AnomalyAlert::UnknownRemoteIp) {
                    alreadyAlerted = true;
                    break;
                }
            }
            if (!alreadyAlerted) {
                AnomalyAlert alert;
                alert.type = AnomalyAlert::UnknownRemoteIp;
                alert.processName = conn.processName;
                alert.pid = conn.pid;
                alert.remoteIp = conn.remoteAddress;
                alert.remotePort = conn.remotePort.toInt();
                alert.description = QString("'%1' (PID %2) connected to new unknown remote %3:%4")
                    .arg(conn.processName).arg(conn.pid).arg(conn.remoteAddress).arg(conn.remotePort);
                alert.timestamp = now;
                m_recentAlerts.prepend(alert);
                if (m_recentAlerts.size() > 100) m_recentAlerts.removeLast();
                emit anomalyDetected(alert);
            }
        }

        // Alert 3: Excessive connections from a single process
        m_processConnCount[conn.processName]++;
        if (m_processConnCount[conn.processName] >= 15 &&
            !isWhitelisted(conn.processName)) {
            bool alreadyAlerted = false;
            for (const auto &a : m_recentAlerts) {
                if (a.processName == conn.processName &&
                    a.type == AnomalyAlert::ExcessiveConnections) {
                    alreadyAlerted = true;
                    break;
                }
            }
            if (!alreadyAlerted) {
                AnomalyAlert alert;
                alert.type = AnomalyAlert::ExcessiveConnections;
                alert.processName = conn.processName;
                alert.pid = conn.pid;
                alert.description = QString("'%1' (PID %2) has %3 concurrent connections — possible C2 behavior")
                    .arg(conn.processName).arg(conn.pid).arg(m_processConnCount[conn.processName]);
                alert.timestamp = now;
                m_recentAlerts.prepend(alert);
                if (m_recentAlerts.size() > 100) m_recentAlerts.removeLast();
                emit anomalyDetected(alert);
            }
        }

        // Alert 4: Suspicious port usage
        int port = conn.remotePort.toInt();
        if (isSuspiciousPort(port, conn.protocol)) {
            bool alreadyAlerted = false;
            for (const auto &a : m_recentAlerts) {
                if (a.processName == conn.processName &&
                    a.remoteIp == conn.remoteAddress &&
                    a.remotePort == port &&
                    a.type == AnomalyAlert::SuspiciousPort) {
                    alreadyAlerted = true;
                    break;
                }
            }
            if (!alreadyAlerted) {
                AnomalyAlert alert;
                alert.type = AnomalyAlert::SuspiciousPort;
                alert.processName = conn.processName;
                alert.pid = conn.pid;
                alert.remoteIp = conn.remoteAddress;
                alert.remotePort = port;
                alert.description = QString("'%1' (PID %2) connecting to suspicious port %3/%4 on %5")
                    .arg(conn.processName).arg(conn.pid).arg(port).arg(conn.protocol).arg(conn.remoteAddress);
                alert.timestamp = now;
                m_recentAlerts.prepend(alert);
                if (m_recentAlerts.size() > 100) m_recentAlerts.removeLast();
                emit anomalyDetected(alert);
            }
        }
    }

    // Cleanup: remove alerts for processes that are now known (whitelisted)
    m_recentAlerts.erase(
        std::remove_if(m_recentAlerts.begin(), m_recentAlerts.end(),
            [&](const AnomalyAlert &a) {
                return isProcessKnown(a.processName) &&
                       a.type != AnomalyAlert::CloudVerifiedMalicious;
            }),
        m_recentAlerts.end());

    // Emit cleared signal if anomalies went away
    if (hadAnomalies && !hasActiveAnomalies())
        emit anomaliesCleared();
}

void NetworkMonitor::cleanupStaleRemotes() {
  // Remove remote tracking entries for processes not seen recently
  // (refreshed connections provide the current set)
  QSet<QString> activeProcesses;
  for (const auto &c : m_connections)
    activeProcesses.insert(c.processName);
  for (auto it = m_processRemotes.begin(); it != m_processRemotes.end(); ) {
    if (!activeProcesses.contains(it.key()))
      it = m_processRemotes.erase(it);
    else
      ++it;
  }
}

void NetworkMonitor::verifyProcessAsync(const QString &processName, int pid,
                                        qint64 expectedStartTime) {
    QString key = QString("%1:%2").arg(processName).arg(pid);
    if (m_pendingVerifications.contains(key)) return;
    m_pendingVerifications.insert(key);

    auto result = QtConcurrent::run([this, processName, pid, key, expectedStartTime]() {
        // PID recycling check: if the start time doesn't match, the original
        // process has exited and this PID belongs to a different process.
        if (expectedStartTime > 0 && getProcessStartTime(pid) != expectedStartTime) {
            QMetaObject::invokeMethod(this, [this, key]() {
                m_pendingVerifications.remove(key);
            }, Qt::QueuedConnection);
            return;
        }

        QString exePath = ProcessMonitor::getExecutablePath(pid);
        if (exePath.isEmpty()) {
            QMetaObject::invokeMethod(this, [this, key]() {
                m_pendingVerifications.remove(key);
            }, Qt::QueuedConnection);
            return;
        }

        QFile file(exePath);
        if (!file.open(QIODevice::ReadOnly)) {
            QMetaObject::invokeMethod(this, [this, key]() {
                m_pendingVerifications.remove(key);
            }, Qt::QueuedConnection);
            return;
        }

        // Read first 10MB for hashing (enough for most binaries)
        static constexpr qint64 MAX_HASH_SIZE = 10 * 1024 * 1024;
        QByteArray data = file.read(MAX_HASH_SIZE);
        file.close();

        QString hash = QString::fromLatin1(
            QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());

        // Phase 1: Check local cloud cache
        bool localMalicious = CloudSignatureManager::instance().isMalicious(hash);
        QString threatName = localMalicious
            ? CloudSignatureManager::instance().getThreatName(hash)
            : QString();

        // Phase 2: Check integrity baseline
        bool inBaseline = false;
        {
            QSqlDatabase db = IntegrityBaseline::instance().database();
            if (db.isOpen()) {
                QSqlQuery q(db);
                q.prepare("SELECT hash FROM baseline WHERE path = ?");
                q.addBindValue(exePath);
                if (q.exec() && q.next()) {
                    QString expectedHash = q.value(0).toString();
                    if (hash == expectedHash) {
                        inBaseline = true;
                    } else {
                        // Hash mismatch — binary was modified since baseline scan
                        QMetaObject::invokeMethod(this, [this, processName, pid, exePath]() {
                            AnomalyAlert alert;
                            alert.type = AnomalyAlert::UnknownRemoteIp; // reuse type for baseline violation
                            alert.processName = processName;
                            alert.pid = pid;
                            alert.description = QString("INTEGRITY BASELINE VIOLATION: '%1' (PID %2) at %3 — binary hash changed")
                                .arg(processName).arg(pid).arg(exePath);
                            alert.timestamp = QDateTime::currentDateTime();
                            m_recentAlerts.prepend(alert);
                            if (m_recentAlerts.size() > 100) m_recentAlerts.removeLast();
                            emit anomalyDetected(alert);
                        }, Qt::QueuedConnection);
                    }
                }
            }
        }

        // Phase 3: Launch cloud triangulation (async, result via signal)
        // Only triangulate if not in baseline (already trusted)
        if (!localMalicious && !inBaseline) {
            CloudSignatureManager::instance().triangulateHash(hash, exePath, pid);
        }

        QDateTime now = QDateTime::currentDateTime();

        QMetaObject::invokeMethod(this, [this, processName, pid, key, hash, localMalicious, threatName]() {
            m_pendingVerifications.remove(key);

            if (localMalicious) {
                AnomalyAlert alert;
                alert.type = AnomalyAlert::CloudVerifiedMalicious;
                alert.processName = processName;
                alert.pid = pid;
                alert.description = QString("CLOUD VERIFIED MALICIOUS: '%1' (PID %2) - %3 (hash: %4)")
                    .arg(processName).arg(pid).arg(threatName).arg(hash.left(16));
                alert.timestamp = QDateTime::currentDateTime();
                m_recentAlerts.prepend(alert);
                if (m_recentAlerts.size() > 100) m_recentAlerts.removeLast();
                emit anomalyDetected(alert);
            }
        }, Qt::QueuedConnection);
    });
    Q_UNUSED(result);
}

bool NetworkMonitor::isLocalAddress(const QString &ip) const {
    return ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" || ip == "*" ||
           ip.startsWith("192.168.") || ip.startsWith("10.") ||
           ip.startsWith("172.16.") || ip.startsWith("172.17.") ||
           ip.startsWith("172.18.") || ip.startsWith("172.19.") ||
           ip.startsWith("172.20.") || ip.startsWith("172.21.") ||
           ip.startsWith("172.22.") || ip.startsWith("172.23.") ||
           ip.startsWith("172.24.") || ip.startsWith("172.25.") ||
           ip.startsWith("172.26.") || ip.startsWith("172.27.") ||
           ip.startsWith("172.28.") || ip.startsWith("172.29.") ||
           ip.startsWith("172.30.") || ip.startsWith("172.31.") ||
           ip == "localhost";
}

bool NetworkMonitor::isSuspiciousPort(int port, const QString &protocol) const {
    if (protocol == "tcp") {
        switch (port) {
        case 23:    // Telnet
        case 135:   // RPC
        case 445:   // SMB
        case 4444:  // Metasploit default
        case 31337: // BackOrifice
            return true;
        case 22:    // SSH
        case 3389:  // RDP
        case 5900: case 5901: // VNC
        case 6660: case 6661: case 6662: case 6663:
        case 6664: case 6665: case 6666: case 6667:
        case 6668: case 6669: // IRC
            return true;
        default:
            return false;
        }
    }
    return false;
}
