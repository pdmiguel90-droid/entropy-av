// SPDX-License-Identifier: GPL-3.0-or-later

#include "IntegrityBaseline.hpp"
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>
#include <QCryptographicHash>
#include <QSqlQuery>
#include <QSqlError>
#include <QDebug>

IntegrityBaseline &IntegrityBaseline::instance() {
  static IntegrityBaseline instance;
  return instance;
}

IntegrityBaseline::IntegrityBaseline(QObject *parent) : QObject(parent) {
  m_searchPaths = {"/usr/bin", "/bin", "/usr/sbin", "/sbin",
                   "/usr/local/bin"};

  QString appData = QStandardPaths::writableLocation(
      QStandardPaths::AppDataLocation);
  QDir().mkpath(appData + "/db");
  m_dbPath = appData + "/db/integrity.db";

  initialize();

  connect(&m_verifyTimer, &QTimer::timeout, this,
          &IntegrityBaseline::verifyIntegrity);
}

IntegrityBaseline::~IntegrityBaseline() {
  if (m_db.isOpen())
    m_db.close();
}

bool IntegrityBaseline::initialize() {
  m_db = QSqlDatabase::addDatabase("QSQLITE", "integrity_db");
  m_db.setDatabaseName(m_dbPath);

  if (!m_db.open()) {
    qWarning() << "IntegrityBaseline: Failed to open DB:" << m_db.lastError().text();
    return false;
  }

  QSqlQuery q(m_db);
  if (!q.exec("CREATE TABLE IF NOT EXISTS baseline ("
              "path TEXT PRIMARY KEY,"
              "hash TEXT NOT NULL,"
              "file_size INTEGER DEFAULT 0,"
              "first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,"
              "last_verified DATETIME DEFAULT CURRENT_TIMESTAMP)"))
    return false;

  if (!q.exec("CREATE TABLE IF NOT EXISTS changes ("
              "id INTEGER PRIMARY KEY AUTOINCREMENT,"
              "path TEXT NOT NULL,"
              "expected_hash TEXT NOT NULL,"
              "actual_hash TEXT NOT NULL,"
              "detected_at DATETIME DEFAULT CURRENT_TIMESTAMP,"
              "resolved INTEGER DEFAULT 0)"))
    return false;

  // Check last baseline update time
  QSqlQuery tq(m_db);
  if (tq.exec("SELECT MAX(last_verified) FROM baseline") && tq.next())
    m_lastBaselineUpdate = tq.value(0).toDateTime();

  return true;
}

bool IntegrityBaseline::isElfBinary(const QString &filePath) const {
  QFile f(filePath);
  if (!f.open(QIODevice::ReadOnly))
    return false;
  char magic[4];
  if (f.read(magic, 4) != 4)
    return false;
  f.close();
  return (magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' &&
          magic[3] == 'F');
}

QString IntegrityBaseline::computeFileHash(const QString &filePath) const {
  QFile file(filePath);
  if (!file.open(QIODevice::ReadOnly))
    return {};

  QCryptographicHash crypto(QCryptographicHash::Sha256);
  if (crypto.addData(&file))
    return QString(crypto.result().toHex());
  return {};
}

QStringList IntegrityBaseline::scanDirectories() const {
  QStringList entries;
  for (const QString &dir : m_searchPaths) {
    QDirIterator it(dir, QDir::Files | QDir::NoDotAndDotDot,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
      QString path = it.next();
      QFileInfo fi(path);
      if (fi.isFile() && fi.isExecutable() && fi.size() > 0)
        entries.append(fi.absoluteFilePath());
    }
  }

  // Deduplicate by canonical path
  QSet<QString> seen;
  QStringList unique;
  for (const QString &e : entries) {
    QString canon = QFileInfo(e).canonicalFilePath();
    if (!canon.isEmpty() && !seen.contains(canon)) {
      seen.insert(canon);
      unique.append(canon);
    }
  }
  return unique;
}

void IntegrityBaseline::scanBaseline() {
  QStringList paths = scanDirectories();
  int count = 0;

  m_db.transaction();
  QSqlQuery q(m_db);
  q.prepare("INSERT OR REPLACE INTO baseline (path, hash, file_size, "
            "last_verified) VALUES (?, ?, ?, CURRENT_TIMESTAMP)");

  for (const QString &path : paths) {
    if (!isElfBinary(path))
      continue;

    QString hash = computeFileHash(path);
    if (hash.isEmpty())
      continue;

    qint64 size = QFileInfo(path).size();
    q.addBindValue(path);
    q.addBindValue(hash);
    q.addBindValue(size);
    if (q.exec())
      count++;
  }
  m_db.commit();

  m_lastBaselineUpdate = QDateTime::currentDateTime();
  qInfo() << "IntegrityBaseline: Scanned" << count << "binaries";
  emit baselineUpdated(count);
}

QDateTime IntegrityBaseline::lastPackageManagerActivity() const {
  QDateTime latest;
  QStringList logs = {"/var/log/dpkg.log", "/var/log/apt/history.log",
                      "/var/log/pacman.log", "/var/log/zypp/history",
                      "/var/log/yum.log", "/var/log/portage.log"};

  for (const QString &log : logs) {
    QFileInfo fi(log);
    if (fi.exists()) {
      QDateTime mtime = fi.lastModified();
      if (mtime.isValid() && (!latest.isValid() || mtime > latest))
        latest = mtime;
    }
  }
  return latest;
}

static bool packageManagerRunning() {
  // Check for active package manager lock files
  static const QStringList lockFiles = {
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
    "/var/lib/pacman/db.lck",
    "/var/lib/rpm/.rpm.lock",
    "/var/lib/dnf/lock",
    "/var/lib/zypp/lock"
  };
  for (const QString &lk : lockFiles) {
    if (QFileInfo::exists(lk))
      return true;
  }
  return false;
}

bool IntegrityBaseline::isInMaintenanceWindow() const {
  if (packageManagerRunning())
    return true;

  QDateTime pmTime = lastPackageManagerActivity();
  if (!pmTime.isValid())
    return false;

  // 24-hour window after last package manager activity
  return pmTime.secsTo(QDateTime::currentDateTime()) < 86400;
}

void IntegrityBaseline::verifyIntegrity() {
  QStringList paths = scanDirectories();
  int changed = 0;
  int total = 0;

  bool maintenance = isInMaintenanceWindow();

  QSqlQuery q(m_db);
  QSqlQuery ins(m_db);
  ins.prepare("INSERT INTO changes (path, expected_hash, actual_hash) "
              "VALUES (?, ?, ?)");

  QSqlQuery upd(m_db);
  upd.prepare("UPDATE baseline SET hash = ?, last_verified = CURRENT_TIMESTAMP "
              "WHERE path = ?");

  for (const QString &path : paths) {
    if (!isElfBinary(path))
      continue;

    QString hash = computeFileHash(path);
    if (hash.isEmpty())
      continue;

    // Check baseline
    q.prepare("SELECT hash FROM baseline WHERE path = ?");
    q.addBindValue(path);
    if (!q.exec() || !q.next()) {
      total++;
      continue; // Not in baseline yet (will be picked up by next scan)
    }

    QString expected = q.value(0).toString();
    if (hash == expected) {
      total++;
      continue; // Unchanged
    }

    total++;
    changed++;

    if (maintenance) {
      // Package manager recently ran → legitimate update, update baseline
      upd.addBindValue(hash);
      upd.addBindValue(path);
      upd.exec();
      qInfo() << "IntegrityBaseline: Updating baseline for" << path
              << "(maintenance window)";
    } else {
      // Unexpected change outside maintenance → possible supply chain attack
      qWarning() << "🔴 Integrity Violation:" << path
                 << "expected:" << expected.left(16) + "..."
                 << "got:" << hash.left(16) + "...";
      ins.addBindValue(path);
      ins.addBindValue(expected);
      ins.addBindValue(hash);
      if (ins.exec())
        emit integrityViolation(path, expected, hash);
    }
  }

  qInfo() << "IntegrityBaseline: Checked" << total << "binaries,"
          << changed << "changed";
  emit integrityCheckComplete(changed, total);
}

int IntegrityBaseline::baselineCount() const {
  QSqlQuery q(m_db);
  if (q.exec("SELECT COUNT(*) FROM baseline") && q.next())
    return q.value(0).toInt();
  return 0;
}

QDateTime IntegrityBaseline::lastBaselineUpdate() const {
  return m_lastBaselineUpdate;
}

QList<IntegrityChange> IntegrityBaseline::recentChanges(int limit) const {
  QList<IntegrityChange> list;
  QSqlQuery q(m_db);
  q.prepare("SELECT path, expected_hash, actual_hash, detected_at "
            "FROM changes WHERE resolved = 0 ORDER BY detected_at DESC LIMIT ?");
  q.addBindValue(limit);
  if (q.exec()) {
    while (q.next()) {
      IntegrityChange c;
      c.path = q.value(0).toString();
      c.expectedHash = q.value(1).toString();
      c.actualHash = q.value(2).toString();
      c.detectedAt = q.value(3).toDateTime();
      list.append(c);
    }
  }
  return list;
}

QSqlDatabase IntegrityBaseline::database() const {
    return m_db;
}

void IntegrityBaseline::startPeriodicVerification(int intervalMs) {
  m_verifyTimer.stop();
  m_verifyTimer.start(intervalMs);
}
