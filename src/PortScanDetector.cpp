// SPDX-License-Identifier: GPL-3.0-or-later

#include "PortScanDetector.hpp"
#include <QFile>
#include <QDebug>
#include <QRegularExpression>

PortScanDetector::PortScanDetector(QObject *parent)
    : QObject(parent), m_timer(new QTimer(this))
{
    connect(m_timer, &QTimer::timeout, this, &PortScanDetector::refresh);
}

PortScanDetector::~PortScanDetector() { stop(); }

void PortScanDetector::start(int intervalMs) {
    if (!m_running) {
        m_running = true;
        m_timer->start(intervalMs);
    }
}

void PortScanDetector::stop() {
    if (m_running) {
        m_running = false;
        m_timer->stop();
    }
}

void PortScanDetector::setThreshold(int portCount, int windowSecs) {
    m_thresholdPorts = qBound(3, portCount, 100);
    m_thresholdWindow = qBound(1, windowSecs, 60);
}

void PortScanDetector::addWhitelistedIp(const QString &ip) {
    m_whitelist.insert(ip);
}

void PortScanDetector::removeWhitelistedIp(const QString &ip) {
    m_whitelist.remove(ip);
}

bool PortScanDetector::isWhitelisted(const QString &ip) const {
    return m_whitelist.contains(ip);
}

void PortScanDetector::refresh() {
    QFile tcpFile("/proc/net/tcp");
    if (tcpFile.open(QIODevice::ReadOnly))
        parseProcNetTcp(tcpFile.readAll(), "tcp");

    QFile tcp6File("/proc/net/tcp6");
    if (tcp6File.open(QIODevice::ReadOnly))
        parseProcNetTcp(tcp6File.readAll(), "tcp6");

    QDateTime now = QDateTime::currentDateTime();

    // Expire old entries and check for scan clearing
    QStringList expired;
    for (auto it = m_entries.begin(); it != m_entries.end(); ++it) {
        if (it.value().lastSeen.secsTo(now) > m_thresholdWindow * 2) {
            expired.append(it.key());
            if (m_alertedIps.remove(it.key()))
                emit scanCleared(it.key());
        }
    }
    for (const QString &ip : expired)
        m_entries.remove(ip);
}

void PortScanDetector::parseProcNetTcp(const QByteArray &data, const QString &label) {
    QList<QByteArray> lines = data.split('\n');
    QDateTime now = QDateTime::currentDateTime();

    for (int i = 1; i < lines.size(); ++i) {
        QByteArray line = lines[i].trimmed();
        if (line.isEmpty()) continue;

        // Format: sl  local_address  rem_address   st  ...
        // Fields are space-separated, indices: 1=local, 2=remote, 3=state
        QString lineStr = QString::fromLatin1(line);
        QStringList parts = lineStr.split(' ', Qt::SkipEmptyParts);
        if (parts.size() < 4) continue;

        // State 0A = SYN_RECV (port scan indicator)
        // We also track ESTAB (01) to detect rapid connections
        QString state = parts[3];
        if (state != "0A" && state != "01") continue;

        QString remoteHex = parts[2];
        int colonIdx = remoteHex.lastIndexOf(':');
        if (colonIdx == -1) continue;

        QString ipHex = remoteHex.left(colonIdx);
        QString portHex = remoteHex.mid(colonIdx + 1);

        QString ip = hexToIp(ipHex);
        bool ok = false;
        int port = portHex.toInt(&ok, 16);
        if (!ok || ip.isEmpty()) continue;

        if (m_whitelist.contains(ip)) continue;

        auto &entry = m_entries[ip];
        entry.ports.insert(port);
        entry.lastSeen = now;
        if (!entry.firstSeen.isValid())
            entry.firstSeen = now;

        // Check threshold
        if (!m_alertedIps.contains(ip) &&
            entry.ports.size() >= m_thresholdPorts &&
            entry.firstSeen.secsTo(now) <= m_thresholdWindow)
        {
            m_alertedIps.insert(ip);
            ScanAlert alert;
            alert.sourceIp = ip;
            alert.targetPortCount = entry.ports.size();
            alert.targetPorts = entry.ports.values();
            std::sort(alert.targetPorts.begin(), alert.targetPorts.end());
            alert.firstSeen = entry.firstSeen;
            alert.lastSeen = entry.lastSeen;
            emit portScanDetected(alert);
        }
    }
}

QString PortScanDetector::hexToIp(const QString &hex) const {
    if (hex.length() == 8) {
        // IPv4: encoded as little-endian hex groups
        bool ok;
        QList<int> octets;
        for (int i = 6; i >= 0; i -= 2) {
            octets.append(hex.mid(i, 2).toInt(&ok, 16));
            if (!ok) return {};
        }
        return QString("%1.%2.%3.%4")
            .arg(octets[0]).arg(octets[1]).arg(octets[2]).arg(octets[3]);
    }
    return {};
}
