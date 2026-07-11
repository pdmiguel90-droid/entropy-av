// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef PROCESSMONITOR_HPP
#define PROCESSMONITOR_HPP

#include <QObject>
#include <QString>
#include <QSet>
#include <QTimer>
#include <QMap>

class ProcessMonitor : public QObject {
    Q_OBJECT
public:
    explicit ProcessMonitor(QObject *parent = nullptr);
    ~ProcessMonitor();

    bool start();
    void stop();
    bool isRunning() const { return m_running; }

    static QString getExecutablePath(int pid);
    static bool terminateProcess(int pid);

signals:
    void processStarted(int pid, const QString &exePath);
    void processFinished(int pid);

private slots:
    void scanProcesses();

private:
  bool m_running = false;
  bool m_initialBaselineCollected = false;
  QTimer *m_timer;
  QSet<int> m_activePids;
  QMap<int, QString> m_pidToPath;

    void updateProcessList();
};

#endif // PROCESSMONITOR_HPP
