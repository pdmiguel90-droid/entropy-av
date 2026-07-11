// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SCANHISTORYMANAGER_HPP
#define SCANHISTORYMANAGER_HPP

#include <QDateTime>
#include <QObject>
#include <QSqlDatabase>
#include <QString>
#include <QVector>

struct ScanRecord {
  int id;
  QDateTime timestamp;
  QString path;
  int filesScanned;
  int threatsFound;
};

struct ThreatRecord {
  int id;
  int scanId;
  QString filePath;
  QString virusName;
  QString action;
  QDateTime timestamp;
};

struct QuarantineRecord {
  int id;
  QString originalPath;
  QString quarantinePath;
  QString virusName;
  QDateTime timestamp;
};

class ScanHistoryManager : public QObject {
  Q_OBJECT
public:
  static ScanHistoryManager &instance();

  bool initialize();

  // Scan operations
  int addScan(const QString &path, int filesScanned, int threatsFound);
  void updateScan(int scanId, int filesScanned, int threatsFound);
  void addThreat(int scanId, const QString &filePath, const QString &virusName,
                 const QString &action);

  // Query operations
  QVector<ScanRecord> getRecentScans(int days = 30);
  QVector<ThreatRecord> getThreatsByScanId(int scanId);
  QVector<ThreatRecord> getRecentThreats(int days = 30);
  int getTotalThreatsCount(int days = 30);
  QMap<QString, int> getTopThreats(int limit = 10);

  // Quarantine operations
  void addQuarantine(const QString &originalPath, const QString &quarantinePath,
                     const QString &virusName);
  QVector<QuarantineRecord> getQuarantineFiles();
  void removeQuarantine(int id);

  // Cleanup
  void cleanOldRecords(int days);
  void clearAllHistory();

signals:
  void historyChanged();

private:
  ScanHistoryManager();
  ~ScanHistoryManager();
  ScanHistoryManager(const ScanHistoryManager &) = delete;
  ScanHistoryManager &operator=(const ScanHistoryManager &) = delete;

  QSqlDatabase db;
  bool createTables();
};

#endif // SCANHISTORYMANAGER_HPP
