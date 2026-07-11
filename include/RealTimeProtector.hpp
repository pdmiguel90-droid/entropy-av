// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef REALTIMEPROTECTOR_HPP
#define REALTIMEPROTECTOR_HPP

#include <QDateTime>
#include <QMap>
#include <QObject>
#include <QSet>
#include <QSocketNotifier>
#include <QString>
#include <QStringList>

class Scanner;
class SignatureDatabase;

struct FanCacheEntry {
  QString hash;
  QDateTime timestamp;
  bool isThreat;
  QString threatName;
  bool isValid() const { return !hash.isEmpty(); }
  bool isExpired(int secs = 300) const {
    return timestamp.secsTo(QDateTime::currentDateTime()) > secs;
  }
};

class RealTimeProtector : public QObject {
  Q_OBJECT

public:
  explicit RealTimeProtector(Scanner &scanner, QObject *parent = nullptr);
  ~RealTimeProtector();

  bool start();
  void stop();
  bool isRunning() const { return m_running; }
  bool isPermissionMode() const { return m_usePermEvents; }
  bool fanotifyAvailable() const { return m_fanotifyFd >= 0; }

  bool addWatchPath(const QString &path, bool recursive = true);
  void removeWatchPath(const QString &path);

  int getFilesScanned() const { return m_filesScanned; }
  int getThreatsBlocked() const { return m_threatsBlocked; }

signals:
  void protectionStarted();
  void protectionStopped();
  void fileAccessDetected(const QString &path);
  void threatBlocked(const QString &path, const QString &threatName);
  void scanningFile(const QString &path);
  void statisticsUpdated(int filesScanned, int threatsBlocked);

private slots:
  void handleFanotifyEvents();

private:
  Scanner &m_scanner;
  int m_fanotifyFd = -1;
  QSocketNotifier *m_notifier = nullptr;
  bool m_running = false;
  bool m_usePermEvents = false;

  // Scan cache keyed by file path
  QMap<QString, FanCacheEntry> m_scanCache;

  // Statistics
  int m_filesScanned = 0;
  int m_threatsBlocked = 0;

  // Quick checks (no hash needed, no blocking I/O)
  bool shouldSkip(const QString &filePath);
  QString quickHash(const QString &filePath);

  // Permission response
  void respond(int eventFd, bool allow);
  QString getPathFromFd(int fd);

  // Background scan
  void backgroundScan(const QString &filePath, const QString &hash);

  void cleanupCache();
};

#endif
