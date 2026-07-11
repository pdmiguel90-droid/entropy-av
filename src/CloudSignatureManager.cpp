// SPDX-License-Identifier: GPL-3.0-or-later

#include "CloudSignatureManager.hpp"
#include <QCryptographicHash>
#include <QFile>
#include <QTextStream>
#include <QStandardPaths>
#include <QSettings>
#include <QDir>
#include <QDebug>
#include <QSqlQuery>
#include <QSqlError>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QUrlQuery>

CloudSignatureManager &CloudSignatureManager::instance() {
  static CloudSignatureManager instance;
  return instance;
}

CloudSignatureManager::CloudSignatureManager(QObject *parent)
    : QObject(parent) {
  QString appDataPath =
      QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
  QDir().mkpath(appDataPath + "/db");
  m_dbPath = appDataPath + "/db/entropy_cloud.db";

  initialize();

  connect(&m_feedTimer, &QTimer::timeout, this,
          &CloudSignatureManager::fetchRecentFromMB);
  connect(&m_urlFeedTimer, &QTimer::timeout, this,
          &CloudSignatureManager::fetchRecentUrls);
  connect(&m_ipFeedTimer, &QTimer::timeout, this,
          &CloudSignatureManager::fetchRecentIps);
  connect(&m_cleanupTimer, &QTimer::timeout, this,
          &CloudSignatureManager::cleanupStaleTriangulations);
  m_cleanupTimer.start(300000); // every 5 minutes
}

CloudSignatureManager::~CloudSignatureManager() {
  if (m_db.isOpen())
    m_db.close();
}

bool CloudSignatureManager::initialize() {
  m_db = QSqlDatabase::addDatabase("QSQLITE", "entropy_cloud_db");
  m_db.setDatabaseName(m_dbPath);

  if (!m_db.open()) {
    qWarning() << "Failed to open cloud database:" << m_db.lastError().text();
    return false;
  }

  QSqlQuery query(m_db);
  if (!query.exec("CREATE TABLE IF NOT EXISTS signatures ("
                  "hash TEXT PRIMARY KEY,"
                  "name TEXT NOT NULL,"
                  "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)"))
    return false;

  query.exec("CREATE TABLE IF NOT EXISTS triangulation_cache ("
             "hash TEXT PRIMARY KEY,"
             "threat_name TEXT,"
             "source_count INTEGER DEFAULT 0,"
             "sources TEXT,"
             "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)");

  query.exec("CREATE TABLE IF NOT EXISTS url_reputation ("
             "url_hash TEXT PRIMARY KEY,"
             "url TEXT NOT NULL,"
             "threat_name TEXT,"
             "category TEXT,"
             "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)");

  query.exec("CREATE TABLE IF NOT EXISTS ip_reputation ("
             "ip TEXT PRIMARY KEY,"
             "threat_name TEXT,"
             "category TEXT,"
             "source TEXT,"
             "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)");

  return true;
}

bool CloudSignatureManager::isMalicious(const QString &hash) const {
  QSqlQuery query(m_db);
  query.prepare("SELECT 1 FROM signatures WHERE hash = ?");
  query.addBindValue(hash.toLower());
  return query.exec() && query.next();
}

void CloudSignatureManager::addMaliciousHash(const QString &hash,
                                              const QString &name) {
  if (hash.isEmpty())
    return;

  QSqlQuery query(m_db);
  query.prepare("INSERT OR REPLACE INTO signatures (hash, name) VALUES (?, ?)");
  query.addBindValue(hash.toLower());
  query.addBindValue(name);

  if (!query.exec()) {
    qWarning() << "Failed to add malicious hash to SQL:"
               << query.lastError().text();
  }
}

QString CloudSignatureManager::getThreatName(const QString &hash) const {
  QSqlQuery query(m_db);
  query.prepare("SELECT name FROM signatures WHERE hash = ?");
  query.addBindValue(hash.toLower());
  if (query.exec() && query.next()) {
    return query.value(0).toString();
  }
  return "Cloud.Entropy.Generic";
}

int CloudSignatureManager::count() const {
  QSqlQuery query(m_db);
  if (query.exec("SELECT COUNT(*) FROM signatures") && query.next()) {
    return query.value(0).toInt();
  }
  return 0;
}

int CloudSignatureManager::triangulationCacheCount() const {
  QSqlQuery query(m_db);
  if (query.exec("SELECT COUNT(*) FROM triangulation_cache") && query.next()) {
    return query.value(0).toInt();
  }
  return 0;
}

void CloudSignatureManager::updateFromOnline(const QString &url) {
  if (url.isEmpty())
    return;

  qInfo() << "EntropyCloud: Fetching manual update from" << url;

  QNetworkAccessManager *manager = new QNetworkAccessManager(this);
  QNetworkRequest request(url);
  QNetworkReply *reply = manager->get(request);

  connect(reply, &QNetworkReply::finished, [this, reply, manager]() {
    if (reply->error() == QNetworkReply::NoError) {
      QByteArray data = reply->readAll();
      QString content = QString::fromUtf8(data);
      QStringList lines = content.split('\n', Qt::SkipEmptyParts);

      int added = 0;
      m_db.transaction();
      for (const QString &line : lines) {
        QString trimmed = line.trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith('#'))
          continue;

        QStringList parts = trimmed.split(':');
        if (parts.size() >= 2) {
          addMaliciousHash(parts[0], parts[1]);
          added++;
        }
      }
      m_db.commit();
      qInfo() << "EntropyCloud: Update successful." << added
              << "signatures added/updated.";
      emit updated();
    } else {
      qWarning() << "EntropyCloud: Update failed:" << reply->errorString();
    }
    reply->deleteLater();
    manager->deleteLater();
  });
}

// ============================================================================
// HASH TRIANGULATION (MB + CIRCL + VT)
// ============================================================================

void CloudSignatureManager::triangulateHash(const QString &hash,
                                             const QString &filePath,
                                             int pid) {
  if (hash.isEmpty())
    return;

  // Check cache first
  QString cached = cachedTriangulation(hash);
  if (!cached.isEmpty()) {
    // Cache exists: emit immediately with cached data
    QSqlQuery q(m_db);
    q.prepare("SELECT source_count, sources FROM triangulation_cache WHERE hash = ?");
    q.addBindValue(hash.toLower());
    if (q.exec() && q.next()) {
      int sc = q.value(0).toInt();
      QString srcs = q.value(1).toString();
      emit hashTriangulated(hash, cached, sc, srcs.split(",", Qt::SkipEmptyParts),
                            filePath, pid);
    }
    return;
  }

  // Avoid duplicate triangulations in flight
  if (m_pendingTriangulations.contains(hash))
    return;

  TriangulationState state;
  state.hash = hash;
  state.filePath = filePath;
  state.pid = pid;
  m_pendingTriangulations.insert(hash, state);

  queryMalwareBazaar(hash, filePath, pid);
  queryCircl(hash, filePath, pid);
  queryVirusTotal(hash, filePath, pid);
}

void CloudSignatureManager::queryMalwareBazaar(const QString &hash,
                                                const QString &filePath,
                                                int pid) {
  QNetworkRequest req(QUrl("https://bazaar.abuse.ch/api/"));
  req.setHeader(QNetworkRequest::ContentTypeHeader,
                "application/x-www-form-urlencoded");
  req.setTransferTimeout(20000);

  QUrlQuery query;
  query.addQueryItem("query", "get_info");
  query.addQueryItem("hash", hash);

  QNetworkReply *reply =
      m_triNet.post(req, query.toString(QUrl::FullyEncoded).toUtf8());
  connect(reply, &QNetworkReply::finished, this,
          [this, reply, hash, filePath, pid]() {
            reply->deleteLater();
            onMbTriangulationReply(hash, filePath, pid, reply);
          });
}

void CloudSignatureManager::queryCircl(const QString &hash,
                                        const QString &filePath, int pid) {
  QNetworkRequest req(
      QUrl(QString("https://hashlookup.circl.lu/lookup/sha256/%1").arg(hash)));
  req.setTransferTimeout(15000);

  QNetworkReply *reply = m_triNet.get(req);
  connect(reply, &QNetworkReply::finished, this,
          [this, reply, hash, filePath, pid]() {
            reply->deleteLater();
            onCirclTriangulationReply(hash, filePath, pid, reply);
          });
}

void CloudSignatureManager::queryVirusTotal(const QString &hash,
                                             const QString &filePath,
                                             int pid) {
  QString vtKey = [this]() {
    // Get VT key from settings
    QSettings s("Entropy-AV", "Entropy-AV");
    return s.value("cloudApiKey", "").toString();
  }();

  if (vtKey.isEmpty()) {
    // No VT key: mark as done with no result
    auto it = m_pendingTriangulations.find(hash);
    if (it != m_pendingTriangulations.end()) {
      it->vtDone = true;
      finalizeTriangulation(hash);
    }
    return;
  }

  QNetworkRequest req(
      QUrl(QString("https://www.virustotal.com/api/v3/files/%1").arg(hash)));
  req.setRawHeader("x-apikey", vtKey.toUtf8());
  req.setTransferTimeout(20000);

  QNetworkReply *reply = m_triNet.get(req);
  connect(reply, &QNetworkReply::finished, this,
          [this, reply, hash, filePath, pid]() {
            reply->deleteLater();
            onVtTriangulationReply(hash, filePath, pid, reply);
          });
}

void CloudSignatureManager::onMbTriangulationReply(const QString &hash,
                                                    const QString &filePath,
                                                    int pid,
                                                    QNetworkReply *reply) {
  auto it = m_pendingTriangulations.find(hash);
  if (it == m_pendingTriangulations.end())
    return;

  it->mbDone = true;

  if (reply->error() == QNetworkReply::NoError) {
    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject obj = doc.object();

    if (obj["response_code"].toInt() == 200) {
      QJsonArray data = obj["data"].toArray();
      if (!data.isEmpty()) {
        QJsonObject entry = data[0].toObject();
        QString sig = entry["signature"].toString();
        if (!sig.isEmpty()) {
          it->mbFound = true;
          it->sources.append("MalwareBazaar");
          if (it->threatName.isEmpty())
            it->threatName = sig;
        }
      }
    }
  }

  finalizeTriangulation(hash);
}

void CloudSignatureManager::onCirclTriangulationReply(const QString &hash,
                                                       const QString &filePath,
                                                       int pid,
                                                       QNetworkReply *reply) {
  auto it = m_pendingTriangulations.find(hash);
  if (it == m_pendingTriangulations.end())
    return;

  it->circlDone = true;

  if (reply->error() == QNetworkReply::NoError) {
    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject obj = doc.object();

    if (!obj.isEmpty()) {
      QString knownMal = obj["KnownMalicious"].toString();
      if (!knownMal.isEmpty() || obj.contains("malware-ba") ||
          !obj["parents"].toArray().isEmpty()) {
        it->circlFound = true;
        it->sources.append("CIRCL");
        if (it->threatName.isEmpty()) {
          if (!knownMal.isEmpty())
            it->threatName = "CIRCL." + knownMal;
          else
            it->threatName = "CIRCL.Suspicious";
        }
      }
    }
  }

  finalizeTriangulation(hash);
}

void CloudSignatureManager::onVtTriangulationReply(const QString &hash,
                                                    const QString &filePath,
                                                    int pid,
                                                    QNetworkReply *reply) {
  auto it = m_pendingTriangulations.find(hash);
  if (it == m_pendingTriangulations.end())
    return;

  it->vtDone = true;

  if (reply->error() == QNetworkReply::NoError) {
    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject obj = doc.object();
    QJsonObject errorObj = obj["error"].toObject();

    if (errorObj.isEmpty()) {
      QJsonObject stats =
          obj["data"].toObject()["attributes"].toObject()["last_analysis_stats"]
              .toObject();
      int malicious = stats["malicious"].toInt(0);
      if (malicious > 0) {
        it->vtFound = true;
        it->sources.append("VirusTotal");
        if (it->threatName.isEmpty()) {
          QJsonObject results =
              obj["data"].toObject()["attributes"].toObject()["last_analysis_results"]
                  .toObject();
          for (auto rit = results.begin(); rit != results.end(); ++rit) {
            if (rit.value().toObject()["category"].toString() == "malicious") {
              it->threatName = rit.value().toObject()["result"].toString();
              break;
            }
          }
          if (it->threatName.isEmpty())
            it->threatName =
                QString("VirusTotal.Malicious (%1 engines)").arg(malicious);
        }
      }
    }
  }

  finalizeTriangulation(hash);
}

void CloudSignatureManager::finalizeTriangulation(const QString &hash) {
  auto it = m_pendingTriangulations.find(hash);
  if (it == m_pendingTriangulations.end())
    return;

  // VT only done if no API key or reply received
  if (!it->mbDone || !it->circlDone || !it->vtDone)
    return;

  int sc = it->sources.size();
  QString srcStr = it->sources.join(",");

  QString threatName;
  if (sc > 0) {
    threatName = it->threatName;
    // Cache to signatures table for fast future lookups
    addMaliciousHash(hash, threatName);
  }

  // Cache triangulation result
  cacheTriangulation(hash, threatName, sc, srcStr);

  // Emit signal
  emit hashTriangulated(hash, threatName, sc, it->sources,
                        it->filePath, it->pid);

  m_pendingTriangulations.remove(hash);
}

void CloudSignatureManager::cleanupStaleTriangulations() {
  QStringList ready;
  for (auto it = m_pendingTriangulations.begin(); it != m_pendingTriangulations.end(); ++it) {
    bool anyDone = it->mbDone || it->circlDone || it->vtDone;
    bool allDone = it->mbDone && it->circlDone && it->vtDone;
    if (!anyDone) {
      // No sources completed — network failure, strand the entry for re-request
      continue;
    }
    if (!allDone) {
      // Partial results — force-complete with what we have
      it->mbDone = true;
      it->circlDone = true;
      it->vtDone = true;
    }
    ready.append(it.key());
  }
  for (const auto &hash : ready)
    finalizeTriangulation(hash);
}

QString CloudSignatureManager::cachedTriangulation(const QString &hash) const {
  QSqlQuery q(m_db);
  q.prepare("SELECT threat_name FROM triangulation_cache WHERE hash = ?");
  q.addBindValue(hash.toLower());
  if (q.exec() && q.next()) {
    return q.value(0).toString();
  }
  return {};
}

void CloudSignatureManager::cacheTriangulation(const QString &hash,
                                                const QString &threatName,
                                                int sourceCount,
                                                const QString &sourcesJson) {
  QSqlQuery q(m_db);
  q.prepare("INSERT OR REPLACE INTO triangulation_cache "
            "(hash, threat_name, source_count, sources) VALUES (?, ?, ?, ?)");
  q.addBindValue(hash.toLower());
  q.addBindValue(threatName);
  q.addBindValue(sourceCount);
  q.addBindValue(sourcesJson);
  if (!q.exec()) {
    qWarning() << "Failed to cache triangulation:" << q.lastError().text();
  }
}

QVector<TriangulationRecord> CloudSignatureManager::getTriangulationHistory(
    int limit) {
  QVector<TriangulationRecord> results;
  QSqlQuery q(m_db);
  q.prepare("SELECT hash, threat_name, source_count, sources, timestamp "
            "FROM triangulation_cache ORDER BY timestamp DESC LIMIT ?");
  q.addBindValue(limit);
  if (q.exec()) {
    while (q.next()) {
      TriangulationRecord r;
      r.hash = q.value(0).toString();
      r.threatName = q.value(1).toString();
      r.sourceCount = q.value(2).toInt();
      r.sources = q.value(3).toString().split(',', Qt::SkipEmptyParts);
      r.timestamp = QDateTime::fromString(q.value(4).toString(), Qt::ISODate);
      results.append(r);
    }
  }
  return results;
}

void CloudSignatureManager::startPeriodicFeed(int intervalMs) {
  m_feedTimer.stop();
  m_feedTimer.start(intervalMs);
  fetchRecentFromMB();
}

void CloudSignatureManager::fetchRecentFromMB() {
  QUrl url("https://mb-api.abuse.ch/api/v1/");
  QNetworkRequest req(url);
  req.setHeader(QNetworkRequest::ContentTypeHeader,
                "application/x-www-form-urlencoded");
  req.setTransferTimeout(30000);

  QUrlQuery params;
  params.addQueryItem("query", "get_recent");
  params.addQueryItem("selector", "time");

  QNetworkReply *reply =
      m_network.post(req, params.toString(QUrl::FullyEncoded).toUtf8());

  connect(reply, &QNetworkReply::finished, this,
          [this, reply]() {
    reply->deleteLater();

    if (reply->error() != QNetworkReply::NoError) {
      qWarning() << "MB Feed: HTTP error:" << reply->errorString();
      emit feedError(reply->errorString());
      return;
    }

    QByteArray raw = reply->readAll();
    QJsonDocument doc = QJsonDocument::fromJson(raw);
    QJsonObject root = doc.object();

    if (root["query_status"].toString() != "ok") {
      qWarning() << "MB Feed: API returned" << root["query_status"].toString();
      emit feedError("MB API: " + root["query_status"].toString());
      return;
    }

    QJsonArray data = root["data"].toArray();
    if (data.isEmpty()) {
      qDebug() << "MB Feed: No new samples";
      return;
    }

    int added = 0;
    m_db.transaction();
    for (const QJsonValue &val : data) {
      QJsonObject entry = val.toObject();
      QString sha256 = entry["sha256_hash"].toString();
      if (sha256.isEmpty())
        continue;

      // Use signature name if available, otherwise file_type
      QString name = entry["signature"].toString();
      if (name.isEmpty())
        name = "MBFeed." + entry["file_type"].toString();
      if (name == "MBFeed.")
        name = "MBFeed.Generic";

      QString lower = sha256.toLower();
      if (!isMalicious(lower)) {
        addMaliciousHash(lower, name);
        added++;
      }
    }
    m_db.commit();

    m_feedTotal += added;
    m_lastFeedUpdate = QDateTime::currentDateTime();

    qInfo() << "MB Feed: Added" << added << "new hashes (total fetched:"
            << m_feedTotal << ")";

    if (added > 0)
      emit updated();
  });
}

void CloudSignatureManager::startUrlFeed(int intervalMs) {
  m_urlFeedTimer.stop();
  m_urlFeedTimer.start(intervalMs);
  fetchRecentUrls();
}

void CloudSignatureManager::fetchRecentUrls() {
  QUrl url("https://urlhaus-api.abuse.ch/v1/url/recent/");
  QNetworkRequest req(url);
  req.setTransferTimeout(30000);

  QNetworkReply *reply = m_network.post(req, QByteArray());

  connect(reply, &QNetworkReply::finished, this, [this, reply]() {
    reply->deleteLater();
    if (reply->error() != QNetworkReply::NoError) {
      qWarning() << "URL Feed: HTTP error:" << reply->errorString();
      emit feedError(reply->errorString());
      return;
    }

    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject root = doc.object();
    if (root["query_status"].toString() != "ok") {
      qWarning() << "URL Feed: API error:" << root["query_status"].toString();
      return;
    }

    QJsonArray data = root["data"].toArray();
    if (data.isEmpty()) return;

    int added = 0;
    m_db.transaction();
    for (const QJsonValue &val : data) {
      QJsonObject entry = val.toObject();
      QString urlStr = entry["url"].toString();
      if (urlStr.isEmpty()) continue;

      QString threat = entry["threat"].toString();
      if (threat.isEmpty()) threat = "malware";
      QString tags = entry["tags"].toString();
      if (!tags.isEmpty()) threat = tags;

      QString urlHash = QString(QCryptographicHash::hash(
          urlStr.toUtf8(), QCryptographicHash::Sha256).toHex());

      QSqlQuery q(m_db);
      q.prepare("INSERT OR IGNORE INTO url_reputation "
                "(url_hash, url, threat_name, category) VALUES (?, ?, ?, ?)");
      q.addBindValue(urlHash);
      q.addBindValue(urlStr);
      q.addBindValue(threat);
      q.addBindValue(QStringLiteral("malware"));
      if (q.exec()) added++;
    }
    m_db.commit();

    m_urlFeedTotal += added;
    m_lastUrlFeedUpdate = QDateTime::currentDateTime();
    qInfo() << "URL Feed: Added" << added << "new URLs (total:"
            << m_urlFeedTotal << ")";
  });
}

bool CloudSignatureManager::isMaliciousUrl(const QString &url) const {
  QString urlHash = QString(QCryptographicHash::hash(
      url.toUtf8(), QCryptographicHash::Sha256).toHex());
  QSqlQuery q(m_db);
  q.prepare("SELECT 1 FROM url_reputation WHERE url_hash = ?");
  q.addBindValue(urlHash);
  return q.exec() && q.next();
}

QString CloudSignatureManager::getUrlThreat(const QString &url) const {
  QString urlHash = QString(QCryptographicHash::hash(
      url.toUtf8(), QCryptographicHash::Sha256).toHex());
  QSqlQuery q(m_db);
  q.prepare("SELECT threat_name FROM url_reputation WHERE url_hash = ?");
  q.addBindValue(urlHash);
  if (q.exec() && q.next())
    return q.value(0).toString();
  return {};
}

void CloudSignatureManager::startIpFeed(int intervalMs) {
  m_ipFeedTimer.start(intervalMs);
  fetchRecentIps();
}

void CloudSignatureManager::fetchRecentIps() {
  QUrl url("https://threatfox-api.abuse.ch/api/v1/");
  QNetworkRequest req(url);
  req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
  req.setTransferTimeout(30000);

  QJsonObject body;
  body["query"] = "get_recent_ioc";
  body["limit"] = 500;

  QNetworkReply *reply = m_network.post(req, QJsonDocument(body).toJson());
  connect(reply, &QNetworkReply::finished, this, [this, reply]() {
    reply->deleteLater();
    if (reply->error() != QNetworkReply::NoError) {
      qWarning() << "IP Feed: HTTP error:" << reply->errorString();
      return;
    }

    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject root = doc.object();
    if (root["query_status"].toString() != "ok") {
      qWarning() << "IP Feed: API error:" << root["query_status"].toString();
      return;
    }

    QJsonArray data = root["data"].toArray();
    if (data.isEmpty()) return;

    int added = 0;
    m_db.transaction();
    QSet<QString> seen;
    m_maliciousIps.clear();
    // Reload from DB to capture any IPs added by other instances
    QSqlQuery loadQ(m_db);
    loadQ.exec("SELECT ip, threat_name FROM ip_reputation");
    while (loadQ.next())
        m_maliciousIps.insert(loadQ.value(0).toString(), loadQ.value(1).toString());
    for (const QJsonValue &val : data) {
      QJsonObject entry = val.toObject();
      QString ioc = entry["ioc"].toString();
      QString threat = entry["threat_type"].toString();
      if (threat.isEmpty()) threat = entry["malware"].toString();
      if (threat.isEmpty()) threat = "unknown";
      QString category = entry["threat_type_desc"].toString();

      // Validate IP format (basic check)
      if (ioc.isEmpty() || seen.contains(ioc)) continue;
      seen.insert(ioc);

      if (!ioc.contains('.')) continue; // skip non-IP IOCs

      QSqlQuery q(m_db);
      q.prepare("INSERT OR IGNORE INTO ip_reputation "
                "(ip, threat_name, category, source) VALUES (?, ?, ?, ?)");
      q.addBindValue(ioc);
      q.addBindValue(threat);
      q.addBindValue(category);
      q.addBindValue("ThreatFox");
      if (q.exec()) {
        added++;
        m_maliciousIps.insert(ioc, threat);
      }
    }
    m_db.commit();

    m_ipFeedTotal += added;
    m_lastIpFeedUpdate = QDateTime::currentDateTime();
    qInfo() << "IP Feed: Added" << added << "new IPs (total:" << m_ipFeedTotal << ")";
  });
}

bool CloudSignatureManager::isMaliciousIp(const QString &ip) const {
  if (m_maliciousIps.contains(ip)) return true;
  QSqlQuery q(m_db);
  q.prepare("SELECT 1 FROM ip_reputation WHERE ip = ?");
  q.addBindValue(ip);
  return q.exec() && q.next();
}

QString CloudSignatureManager::getIpThreat(const QString &ip) const {
  auto it = m_maliciousIps.find(ip);
  if (it != m_maliciousIps.end()) return it.value();
  QSqlQuery q(m_db);
  q.prepare("SELECT threat_name FROM ip_reputation WHERE ip = ?");
  q.addBindValue(ip);
  if (q.exec() && q.next())
    return q.value(0).toString();
  return {};
}

// Stubs for backward compatibility
void CloudSignatureManager::load() {}
void CloudSignatureManager::save() {}
