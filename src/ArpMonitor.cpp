// SPDX-License-Identifier: GPL-3.0-or-later

#include "ArpMonitor.hpp"
#include <QFile>
#include <QDebug>
#include <QRegularExpression>

ArpMonitor::ArpMonitor(QObject *parent)
    : QObject(parent), m_timer(new QTimer(this))
{
    connect(m_timer, &QTimer::timeout, this, &ArpMonitor::refresh);
}

ArpMonitor::~ArpMonitor() { stop(); }

void ArpMonitor::start(int intervalMs) {
    if (!m_running) {
        m_running = true;
        refresh();
        m_timer->start(intervalMs);
    }
}

void ArpMonitor::stop() {
    if (m_running) {
        m_running = false;
        m_timer->stop();
    }
}

void ArpMonitor::addWhitelistedMac(const QString &mac) {
    m_whitelistedMacs.insert(mac.toUpper());
}

void ArpMonitor::addWhitelistedIp(const QString &ip) {
    m_whitelistedIps.insert(ip);
}

void ArpMonitor::refresh() {
    QMap<QString, ArpEntry> current;
    QFile arpFile("/proc/net/arp");
    if (!arpFile.open(QIODevice::ReadOnly))
        return;

    QList<QByteArray> lines = arpFile.readAll().split('\n');
    for (int i = 1; i < lines.size(); ++i) {
        QString line = QString::fromLatin1(lines[i]).trimmed();
        if (line.isEmpty()) continue;

        // Format: IP address HW type Flags HW address Mask Device
        QStringList parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        if (parts.size() < 6) continue;

        QString ip = parts[0];
        QString mac = parts[3];
        QString device = parts[5];

        if (m_whitelistedIps.contains(ip)) continue;
        if (m_whitelistedMacs.contains(mac.toUpper())) continue;

        current[ip] = {mac.toUpper(), device, QDateTime::currentDateTime()};
    }

    detectChanges(current);
    m_lastState = current;
}

void ArpMonitor::detectChanges(const QMap<QString, ArpEntry> &current) {
    QDateTime now = QDateTime::currentDateTime();

    // Detect new entries and MAC changes
    for (auto it = current.begin(); it != current.end(); ++it) {
        const QString &ip = it.key();
        const ArpEntry &cur = it.value();

        auto prevIt = m_lastState.find(ip);
        if (prevIt == m_lastState.end()) {
            // New ARP entry
            ArpChange change;
            change.type = ArpChange::NewEntry;
            change.ip = ip;
            change.mac = cur.mac;
            change.device = cur.device;
            change.timestamp = now;
            emit arpChangeDetected(change);
        } else if (prevIt->mac != cur.mac) {
            // MAC changed for same IP (potential ARP spoofing)
            ArpChange change;
            change.type = ArpChange::MacChanged;
            change.ip = ip;
            change.mac = cur.mac;
            change.oldMac = prevIt->mac;
            change.device = cur.device;
            change.timestamp = now;
            emit arpChangeDetected(change);
        }
    }

    // Detect removed entries
    for (auto it = m_lastState.begin(); it != m_lastState.end(); ++it) {
        if (!current.contains(it.key())) {
            ArpChange change;
            change.type = ArpChange::EntryRemoved;
            change.ip = it.key();
            change.mac = it.value().mac;
            change.device = it.value().device;
            change.timestamp = now;
            emit arpChangeDetected(change);
        }
    }

    // Detect duplicate IPs (same IP, different MACs in current table)
    QMap<QString, QSet<QString>> ipToMacs;
    for (auto it = current.begin(); it != current.end(); ++it)
        ipToMacs[it.key()].insert(it.value().mac);

    for (auto it = ipToMacs.begin(); it != ipToMacs.end(); ++it) {
        if (it.value().size() > 1) {
            ArpChange change;
            change.type = ArpChange::DuplicateIp;
            change.ip = it.key();
            change.mac = it.value().values().join(", ");
            change.timestamp = now;
            emit arpChangeDetected(change);
        }
    }
}
