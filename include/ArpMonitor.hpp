// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef ARPMONITOR_HPP
#define ARPMONITOR_HPP

#include <QObject>
#include <QTimer>
#include <QMap>
#include <QSet>
#include <QDateTime>

struct ArpChange {
    enum Type { NewEntry, MacChanged, EntryRemoved, DuplicateIp };
    Type type;
    QString ip;
    QString mac;
    QString oldMac;
    QString device;
    QDateTime timestamp;
};

class ArpMonitor : public QObject {
    Q_OBJECT
public:
    explicit ArpMonitor(QObject *parent = nullptr);
    ~ArpMonitor();

    void start(int intervalMs = 5000);
    void stop();
    bool isRunning() const { return m_running; }

    void addWhitelistedMac(const QString &mac);
    void addWhitelistedIp(const QString &ip);

signals:
    void arpChangeDetected(const ArpChange &change);

private slots:
    void refresh();

private:
    struct ArpEntry {
        QString mac;
        QString device;
        QDateTime firstSeen;
    };

    void parseProcNetArp();
    void detectChanges(const QMap<QString, ArpEntry> &current);

    QTimer *m_timer;
    bool m_running = false;
    QMap<QString, ArpEntry> m_lastState;
    QSet<QString> m_whitelistedMacs;
    QSet<QString> m_whitelistedIps;
};

#endif
