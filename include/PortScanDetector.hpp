// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef PORTSCANDETECTOR_HPP
#define PORTSCANDETECTOR_HPP

#include <QObject>
#include <QTimer>
#include <QMap>
#include <QSet>
#include <QDateTime>
#include <QPair>

struct ScanAlert {
    QString sourceIp;
    int targetPortCount = 0;
    QList<int> targetPorts;
    QDateTime firstSeen;
    QDateTime lastSeen;
};

class PortScanDetector : public QObject {
    Q_OBJECT
public:
    explicit PortScanDetector(QObject *parent = nullptr);
    ~PortScanDetector();

    void start(int intervalMs = 1000);
    void stop();
    bool isRunning() const { return m_running; }

    void setThreshold(int portCount, int windowSecs);
    int thresholdPorts() const { return m_thresholdPorts; }
    int thresholdWindow() const { return m_thresholdWindow; }

    void addWhitelistedIp(const QString &ip);
    void removeWhitelistedIp(const QString &ip);
    bool isWhitelisted(const QString &ip) const;

signals:
    void portScanDetected(const ScanAlert &alert);
    void scanCleared(const QString &sourceIp);

private slots:
    void refresh();

private:
    struct IpEntry {
        QSet<int> ports;
        QDateTime firstSeen;
        QDateTime lastSeen;
    };

    void parseProcNetTcp(const QByteArray &data, const QString &label);
    QString hexToIp(const QString &hex) const;

    QTimer *m_timer;
    bool m_running = false;
    int m_thresholdPorts = 10;
    int m_thresholdWindow = 5;

    QMap<QString, IpEntry> m_entries;
    QSet<QString> m_whitelist;
    QSet<QString> m_alertedIps;
};

#endif
