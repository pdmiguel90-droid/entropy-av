// SPDX-License-Identifier: GPL-3.0-or-later

#include "HeuristicLearner.hpp"
#include <QDebug>
#include <QDir>
#include <QSqlError>
#include <QSqlQuery>
#include <QStandardPaths>
#include <cmath>

bool HeuristicLearner::Features::get(int idx) const {
  switch (idx) {
  case FI_InTempDir:
    return inTempDir;
  case FI_InRemovableMedia:
    return inRemovableMedia;
  case FI_InUserHome:
    return inUserHome;
  case FI_InSystemPath:
    return inSystemPath;
  case FI_IsExecutable:
    return isExecutable;
  case FI_IsDisguisedExecutable:
    return isDisguisedExecutable;
  case FI_IsPacked:
    return isPacked;
  case FI_HasHighEntropy:
    return hasHighEntropy;
  case FI_AboveScore40:
    return heuristicAboveScore40;
  case FI_IsDestructive:
    return isDestructive;
  case FI_HasDownloadAndExec:
    return hasDownloadAndExec;
  case FI_HasPersistence:
    return hasPersistence;
  case FI_HasPrivilegeEscalation:
    return hasPrivilegeEscalation;
  case FI_IsObfuscated:
    return isObfuscated;
  case FI_HasNetworkSocket:
    return hasNetworkSocket;
  case FI_SandboxNetwork:
    return sandboxNetwork;
  case FI_SandboxProcessSpawn:
    return sandboxProcessSpawn;
  case FI_SandboxFileWrite:
    return sandboxFileWrite;
  case FI_SandboxSignals:
    return sandboxSignals;
  default:
    return false;
  }
}

HeuristicLearner &HeuristicLearner::instance() {
  static HeuristicLearner inst;
  return inst;
}

HeuristicLearner::HeuristicLearner() {
  QString dataPath =
      QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
  QDir().mkpath(dataPath);
  QString dbPath = dataPath + "/heuristic_learner.db";

  m_db = QSqlDatabase::addDatabase("QSQLITE", "heuristic_learner");
  m_db.setDatabaseName(dbPath);

  m_featMalware.fill(0);
  m_featClean.fill(0);

  initDatabase();
  loadModel();
}

HeuristicLearner::~HeuristicLearner() {
  saveModel();
  if (m_db.isOpen())
    m_db.close();
}

void HeuristicLearner::initDatabase() {
  if (!m_db.open()) {
    qWarning() << "HeuristicLearner: cannot open DB:" << m_db.lastError().text();
    return;
  }
  QSqlQuery q(m_db);
  q.exec("CREATE TABLE IF NOT EXISTS heuristic_feedback ("
         "sha256 TEXT PRIMARY KEY,"
         "verdict INTEGER NOT NULL DEFAULT 0,"
         "score INTEGER NOT NULL DEFAULT 0,"
         "timestamp INTEGER NOT NULL)");
  q.exec("CREATE TABLE IF NOT EXISTS bayesian_model ("
         "feature_idx INTEGER PRIMARY KEY,"
         "malware_count INTEGER NOT NULL DEFAULT 0,"
         "clean_count INTEGER NOT NULL DEFAULT 0)");
  q.exec("CREATE TABLE IF NOT EXISTS learner_stats ("
         "key TEXT PRIMARY KEY,"
         "value INTEGER NOT NULL)");
}

void HeuristicLearner::loadModel() {
  QSqlQuery q(m_db);
  if (q.exec("SELECT value FROM learner_stats WHERE key='total_malware'") &&
      q.next())
    m_totalMalware = q.value(0).toInt();
  if (q.exec("SELECT value FROM learner_stats WHERE key='total_clean'") &&
      q.next())
    m_totalClean = q.value(0).toInt();

  if (q.exec("SELECT feature_idx, malware_count, clean_count FROM bayesian_model")) {
    while (q.next()) {
      int idx = q.value(0).toInt();
      if (idx >= 0 && idx < FI_COUNT) {
        m_featMalware[idx] = q.value(1).toInt();
        m_featClean[idx] = q.value(2).toInt();
      }
    }
  }
}

void HeuristicLearner::saveModel() {
  QSqlQuery q(m_db);
  q.exec("DELETE FROM learner_stats");
  q.prepare("INSERT INTO learner_stats (key, value) VALUES (?, ?)");
  q.addBindValue("total_malware");
  q.addBindValue(m_totalMalware);
  q.exec();
  q.addBindValue("total_clean");
  q.addBindValue(m_totalClean);
  q.exec();

  q.exec("DELETE FROM bayesian_model");
  q.prepare("INSERT INTO bayesian_model (feature_idx, malware_count, clean_count) "
            "VALUES (?, ?, ?)");
  for (int i = 0; i < FI_COUNT; i++) {
    q.addBindValue(i);
    q.addBindValue(m_featMalware[i]);
    q.addBindValue(m_featClean[i]);
    q.exec();
  }
}

HeuristicLearner::Verdict HeuristicLearner::hashVerdict(const QString &sha256) {
  QMutexLocker lock(&m_mutex);
  QSqlQuery q(m_db);
  q.prepare("SELECT verdict FROM heuristic_feedback WHERE sha256=?");
  q.addBindValue(sha256);
  if (q.exec() && q.next()) {
    int v = q.value(0).toInt();
    return v == 1 ? KnownClean : KnownMalicious;
  }
  return Unknown;
}

void HeuristicLearner::recordScan(const QString &sha256, const QString &filePath,
                                   const Features &features, int heuristicScore) {
  QMutexLocker lock(&m_mutex);
  ScanRecord rec;
  rec.sha256 = sha256;
  rec.features = features;
  m_pendingScans[filePath] = rec;

  QSqlQuery q(m_db);
  q.prepare("INSERT OR REPLACE INTO heuristic_feedback "
            "(sha256, verdict, score, timestamp) VALUES (?, 0, ?, ?)");
  q.addBindValue(sha256);
  q.addBindValue(heuristicScore);
  q.addBindValue(QDateTime::currentSecsSinceEpoch());
  q.exec();
}

void HeuristicLearner::recordVerdict(const QString &sha256, bool isMalicious) {
  QMutexLocker lock(&m_mutex);

  // Find features from pending scans
  for (auto it = m_pendingScans.begin(); it != m_pendingScans.end(); ++it) {
    if (it->sha256 == sha256) {
      train(it->features, isMalicious);
      m_pendingScans.erase(it);
      break;
    }
  }

  // Update database verdict
  QSqlQuery q(m_db);
  q.prepare("UPDATE heuristic_feedback SET verdict=? WHERE sha256=?");
  q.addBindValue(isMalicious ? 2 : 1);
  q.addBindValue(sha256);
  q.exec();

  saveModel();
}

void HeuristicLearner::recordVerdictByPath(const QString &filePath,
                                            bool isMalicious) {
  QMutexLocker lock(&m_mutex);
  auto it = m_pendingScans.find(filePath);
  if (it == m_pendingScans.end())
    return;

  train(it.value().features, isMalicious);

  QSqlQuery q(m_db);
  q.prepare("UPDATE heuristic_feedback SET verdict=? WHERE sha256=?");
  q.addBindValue(isMalicious ? 2 : 1);
  q.addBindValue(it.value().sha256);
  q.exec();

  m_pendingScans.erase(it);
  saveModel();
}

void HeuristicLearner::train(const Features &features, bool isMalicious) {
  if (isMalicious) {
    m_totalMalware++;
    for (int i = 0; i < FI_COUNT; i++) {
      if (features.get(i))
        m_featMalware[i]++;
    }
  } else {
    m_totalClean++;
    for (int i = 0; i < FI_COUNT; i++) {
      if (features.get(i))
        m_featClean[i]++;
    }
  }
}

double HeuristicLearner::predict(const Features &features) const {
  double logMal = std::log(static_cast<double>(m_totalMalware) /
                           (m_totalMalware + m_totalClean));
  double logCln = std::log(static_cast<double>(m_totalClean) /
                           (m_totalMalware + m_totalClean));

  for (int i = 0; i < FI_COUNT; i++) {
    bool val = features.get(i);
    double pMal = static_cast<double>(m_featMalware[i] + 1) / (m_totalMalware + 2);
    double pCln = static_cast<double>(m_featClean[i] + 1) / (m_totalClean + 2);

    if (val) {
      if (pMal > 0.0)
        logMal += std::log(pMal);
      if (pCln > 0.0)
        logCln += std::log(pCln);
    } else {
      if (pMal < 1.0)
        logMal += std::log(1.0 - pMal);
      if (pCln < 1.0)
        logCln += std::log(1.0 - pCln);
    }
  }

  double pMalExp = std::exp(logMal);
  double pClnExp = std::exp(logCln);
  double denom = pMalExp + pClnExp;
  return denom > 0.0 ? pMalExp / denom : 0.5;
}

int HeuristicLearner::totalTrained() const {
  return (m_totalMalware - 1) + (m_totalClean - 1);
}

double HeuristicLearner::truePositiveRate() const {
  int total = totalTrained();
  if (total == 0)
    return 0.0;
  int malCount = m_totalMalware - 1;
  return static_cast<double>(malCount) / total;
}
