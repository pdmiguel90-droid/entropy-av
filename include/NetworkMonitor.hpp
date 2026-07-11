// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef NETWORKMONITOR_HPP
#define NETWORKMONITOR_HPP

#include <QObject>
#include <QString>
#include <QList>
#include <QTimer>
#include <QMap>
#include <QSet>
#include <QDateTime>
#include <QFutureWatcher>

struct NetworkConnection {
    QString protocol;
    QString localAddress;
    QString localPort;
    QString remoteAddress;
    QString remotePort;
    QString state;
    QString processName;
    int pid;
};

struct AnomalyAlert {
    enum Type { UnexpectedProcess, UnknownRemoteIp, ExcessiveConnections, SuspiciousPort, CloudVerifiedMalicious };
    Type type;
    QString processName;
    int pid = 0;
    QString remoteIp;
    int remotePort = 0;
    QString description;
    QDateTime timestamp;
};

class NetworkMonitor : public QObject {
    Q_OBJECT
public:
    void refreshConnections();
    static NetworkMonitor& instance();
    void startMonitoring(int intervalMs = 2000);
    void stopMonitoring();
    QList<NetworkConnection> connections() const { return m_connections; }
    QList<AnomalyAlert> recentAlerts() const { return m_recentAlerts; }

    void addKnownProcess(const QString &processName);
    void addWhitelistedRemote(const QString &ip);
    void loadWhitelist();
    void whitelistProcess(const QString &processName);
    void unwhitelistProcess(const QString &processName);
    void clearAlertsForProcess(const QString &processName);
    bool isWhitelisted(const QString &processName) const;

    bool hasActiveAnomalies() const { return !m_recentAlerts.isEmpty(); }

signals:
    void connectionsUpdated(const QList<NetworkConnection>& connections);
    void anomalyDetected(const AnomalyAlert &alert);
    void anomaliesCleared();

private:
    explicit NetworkMonitor(QObject *parent = nullptr);
    ~NetworkMonitor();

    void checkAnomalies(const QList<NetworkConnection> &newConns);
    bool isLocalAddress(const QString &ip) const;
    bool isSuspiciousPort(int port, const QString &protocol) const;
    bool isProcessKnown(const QString &processName) const;
    void verifyProcessAsync(const QString &processName, int pid, qint64 expectedStartTime = 0);

    QTimer* m_timer;
    QTimer m_remotesCleanupTimer;
    void cleanupStaleRemotes();
    QList<NetworkConnection> m_connections;
    QList<AnomalyAlert> m_recentAlerts;

    // Process behavior tracking
    QMap<QString, QSet<QString>> m_processRemotes;
    QMap<QString, int> m_processConnCount;
    QSet<QString> m_knownProcesses;
    QSet<QString> m_whitelistedRemotes;
    QSet<QString> m_pendingVerifications;
};

#endif // NETWORKMONITOR_HPP
