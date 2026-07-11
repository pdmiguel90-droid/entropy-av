// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef INTEGRITYBASELINE_HPP
#define INTEGRITYBASELINE_HPP

#include <QObject>
#include <QString>
#include <QStringList>
#include <QSqlDatabase>
#include <QDateTime>
#include <QTimer>

struct IntegrityChange {
  QString path;
  QString expectedHash;
  QString actualHash;
  QDateTime detectedAt;
};

class IntegrityBaseline : public QObject {
  Q_OBJECT
public:
  static IntegrityBaseline &instance();

  bool initialize();
  void scanBaseline();
  void verifyIntegrity();
  bool isInMaintenanceWindow() const;

  int baselineCount() const;
  QDateTime lastBaselineUpdate() const;
  QList<IntegrityChange> recentChanges(int limit = 50) const;
  QSqlDatabase database() const;

signals:
  void integrityViolation(const QString &path, const QString &expectedHash,
                          const QString &actualHash);
  void baselineUpdated(int totalEntries);
  void integrityCheckComplete(int changed, int total);

public slots:
  void startPeriodicVerification(int intervalMs = 3600000);

private:
  explicit IntegrityBaseline(QObject *parent = nullptr);
  ~IntegrityBaseline();

  QStringList scanDirectories() const;
  QString computeFileHash(const QString &filePath) const;
  bool isElfBinary(const QString &filePath) const;
  QDateTime lastPackageManagerActivity() const;

  QStringList m_searchPaths;
  QSqlDatabase m_db;
  QString m_dbPath;
  QTimer m_verifyTimer;
  QDateTime m_lastBaselineUpdate;
};

#endif // INTEGRITYBASELINE_HPP
