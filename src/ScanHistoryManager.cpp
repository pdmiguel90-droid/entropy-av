// SPDX-License-Identifier: GPL-3.0-or-later

#include "ScanHistoryManager.hpp"
#include <QDebug>
#include <QDir>
#include <QSqlError>
#include <QSqlQuery>
#include <QStandardPaths>

ScanHistoryManager &ScanHistoryManager::instance() {
  static ScanHistoryManager instance;
  return instance;
}

ScanHistoryManager::ScanHistoryManager() {
  // Database will be in app data directory
  QString dataPath =
      QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
  QDir().mkpath(dataPath);
  QString dbPath = dataPath + "/history.db";

  db = QSqlDatabase::addDatabase("QSQLITE", "scan_history");
  db.setDatabaseName(dbPath);
}

ScanHistoryManager::~ScanHistoryManager() {
  if (db.isOpen()) {
    db.close();
  }
}

bool ScanHistoryManager::initialize() {
  if (!db.open()) {
    qWarning() << "Failed to open history database:" << db.lastError().text();
    return false;
  }

  return createTables();
}

bool ScanHistoryManager::createTables() {
  QSqlQuery query;

  // Create scans table
  bool success = query.exec("CREATE TABLE IF NOT EXISTS scans ("
                            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                            "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,"
                            "path TEXT NOT NULL,"
                            "files_scanned INTEGER DEFAULT 0,"
                            "threats_found INTEGER DEFAULT 0"
                            ")");

  if (!success) {
    qWarning() << "Failed to create scans table:" << query.lastError().text();
    return false;
  }

  // Create threats table
  success = query.exec("CREATE TABLE IF NOT EXISTS threats ("
                       "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                       "scan_id INTEGER,"
                       "file_path TEXT NOT NULL,"
                       "virus_name TEXT NOT NULL,"
                       "action TEXT,"
                       "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,"
                       "FOREIGN KEY(scan_id) REFERENCES scans(id)"
                       ")");

  if (!success) {
    qWarning() << "Failed to create threats table:" << query.lastError().text();
    return false;
  }

  // Create quarantine table
  success = query.exec("CREATE TABLE IF NOT EXISTS quarantine ("
                       "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                       "original_path TEXT NOT NULL,"
                       "quarantine_path TEXT NOT NULL,"
                       "virus_name TEXT NOT NULL,"
                       "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP"
                       ")");

  if (!success) {
    qWarning() << "Failed to create quarantine table:"
               << query.lastError().text();
    return false;
  }

  return true;
}

int ScanHistoryManager::addScan(const QString &path, int filesScanned,
                                int threatsFound) {
  QSqlQuery query;
  query.prepare("INSERT INTO scans (path, files_scanned, threats_found) VALUES "
                "(?, ?, ?)");
  query.addBindValue(path);
  query.addBindValue(filesScanned);
  query.addBindValue(threatsFound);

  if (query.exec()) {
    emit historyChanged();
    return query.lastInsertId().toInt();
  }

  qWarning() << "Failed to add scan:" << query.lastError().text();
  return -1;
}

void ScanHistoryManager::updateScan(int scanId, int filesScanned,
                                    int threatsFound) {
  QSqlQuery query;
  query.prepare(
      "UPDATE scans SET files_scanned = ?, threats_found = ? WHERE id = ?");
  query.addBindValue(filesScanned);
  query.addBindValue(threatsFound);
  query.addBindValue(scanId);

  if (query.exec()) {
    emit historyChanged();
  }
}

void ScanHistoryManager::addThreat(int scanId, const QString &filePath,
                                   const QString &virusName,
                                   const QString &action) {
  QSqlQuery query;
  query.prepare("INSERT INTO threats (scan_id, file_path, virus_name, action) "
                "VALUES (?, ?, ?, ?)");
  query.addBindValue(scanId);
  query.addBindValue(filePath);
  query.addBindValue(virusName);
  query.addBindValue(action);

  if (!query.exec()) {
    qWarning() << "Failed to add threat:" << query.lastError().text();
  } else {
    emit historyChanged();
  }
}

QVector<ScanRecord> ScanHistoryManager::getRecentScans(int days) {
  QVector<ScanRecord> scans;
  QSqlQuery query;
  query.prepare(
      "SELECT id, timestamp, path, files_scanned, threats_found FROM scans "
      "WHERE timestamp >= datetime('now', '-' || ? || ' days') "
      "ORDER BY timestamp DESC");
  query.addBindValue(days);

  if (query.exec()) {
    while (query.next()) {
      ScanRecord record;
      record.id = query.value(0).toInt();
      record.timestamp = query.value(1).toDateTime();
      record.path = query.value(2).toString();
      record.filesScanned = query.value(3).toInt();
      record.threatsFound = query.value(4).toInt();
      scans.append(record);
    }
  }

  return scans;
}

QVector<ThreatRecord> ScanHistoryManager::getThreatsByScanId(int scanId) {
  QVector<ThreatRecord> threats;
  QSqlQuery query;
  query.prepare("SELECT id, scan_id, file_path, virus_name, action, timestamp "
                "FROM threats WHERE scan_id = ? ORDER BY timestamp");
  query.addBindValue(scanId);

  if (query.exec()) {
    while (query.next()) {
      ThreatRecord r;
      r.id = query.value(0).toInt();
      r.scanId = query.value(1).toInt();
      r.filePath = query.value(2).toString();
      r.virusName = query.value(3).toString();
      r.action = query.value(4).toString();
      r.timestamp = query.value(5).toDateTime();
      threats.append(r);
    }
  }
  return threats;
}

QVector<ThreatRecord> ScanHistoryManager::getRecentThreats(int days) {
  QVector<ThreatRecord> threats;
  QSqlQuery query;
  query.prepare("SELECT id, scan_id, file_path, virus_name, action, timestamp "
                "FROM threats "
                "WHERE timestamp >= datetime('now', '-' || ? || ' days') "
                "ORDER BY timestamp DESC");
  query.addBindValue(days);

  if (query.exec()) {
    while (query.next()) {
      ThreatRecord record;
      record.id = query.value(0).toInt();
      record.scanId = query.value(1).toInt();
      record.filePath = query.value(2).toString();
      record.virusName = query.value(3).toString();
      record.action = query.value(4).toString();
      record.timestamp = query.value(5).toDateTime();
      threats.append(record);
    }
  }

  return threats;
}

int ScanHistoryManager::getTotalThreatsCount(int days) {
  QSqlQuery query;
  query.prepare("SELECT COUNT(*) FROM threats "
                "WHERE timestamp >= datetime('now', '-' || ? || ' days')");
  query.addBindValue(days);

  if (query.exec() && query.next()) {
    return query.value(0).toInt();
  }

  return 0;
}

QMap<QString, int> ScanHistoryManager::getTopThreats(int limit) {
  QMap<QString, int> topThreats;
  QSqlQuery query;
  query.prepare("SELECT virus_name, COUNT(*) as count FROM threats "
                "GROUP BY virus_name ORDER BY count DESC LIMIT ?");
  query.addBindValue(limit);

  if (query.exec()) {
    while (query.next()) {
      topThreats[query.value(0).toString()] = query.value(1).toInt();
    }
  }

  return topThreats;
}

void ScanHistoryManager::cleanOldRecords(int days) {
  QSqlQuery query;
  // Delete old threats
  query.prepare("DELETE FROM threats WHERE timestamp < datetime('now', '-' || "
                "? || ' days')");
  query.addBindValue(days);
  query.exec();

  // Delete old scans
  query.prepare("DELETE FROM scans WHERE timestamp < datetime('now', '-' || ? "
                "|| ' days')");
  query.addBindValue(days);
  if (query.exec()) {
    emit historyChanged();
  }
}

void ScanHistoryManager::clearAllHistory() {
  QSqlQuery query;
  query.exec("DELETE FROM threats");
  query.exec("DELETE FROM scans");
  emit historyChanged();
}

void ScanHistoryManager::addQuarantine(const QString &originalPath,
                                       const QString &quarantinePath,
                                       const QString &virusName) {
  QSqlQuery query;
  query.prepare("INSERT INTO quarantine (original_path, quarantine_path, "
                "virus_name) VALUES (?, ?, ?)");
  query.addBindValue(originalPath);
  query.addBindValue(quarantinePath);
  query.addBindValue(virusName);

  if (!query.exec()) {
    qWarning() << "Failed to add to quarantine table:"
               << query.lastError().text();
  } else {
    emit historyChanged();
  }
}

QVector<QuarantineRecord> ScanHistoryManager::getQuarantineFiles() {
  QVector<QuarantineRecord> files;
  QSqlQuery query("SELECT id, original_path, quarantine_path, virus_name, "
                  "timestamp FROM quarantine ORDER BY timestamp DESC");

  if (query.exec()) {
    while (query.next()) {
      QuarantineRecord record;
      record.id = query.value(0).toInt();
      record.originalPath = query.value(1).toString();
      record.quarantinePath = query.value(2).toString();
      record.virusName = query.value(3).toString();
      record.timestamp = query.value(4).toDateTime();
      files.append(record);
    }
  }
  return files;
}

void ScanHistoryManager::removeQuarantine(int id) {
  QSqlQuery query;
  query.prepare("DELETE FROM quarantine WHERE id = ?");
  query.addBindValue(id);
  if (query.exec()) {
    emit historyChanged();
  }
}
