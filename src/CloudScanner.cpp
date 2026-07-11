// SPDX-License-Identifier: GPL-3.0-or-later

#include "CloudScanner.hpp"
#include "SettingsManager.hpp"
#include <QDebug>
#include <QDirIterator>
#include <QFile>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>
#include <QDir>
#include <QSqlQuery>
#include <QSqlError>
#include <QUrlQuery>

CloudScanner &CloudScanner::instance() {
  static CloudScanner instance;
  return instance;
}

CloudScanner::CloudScanner(QObject *parent) : QObject(parent) {
  m_mbTimer.setSingleShot(true);
  connect(&m_mbTimer, &QTimer::timeout, this, &CloudScanner::processMbQueue);

  m_vtRateTimer.setSingleShot(true);
  m_vtRateTimer.setInterval(16000);
  connect(&m_vtRateTimer, &QTimer::timeout, this, &CloudScanner::processVtQueue);

  connect(&m_cleanupTimer, &QTimer::timeout, this, &CloudScanner::cleanupStaleEntries);
  m_cleanupTimer.start(300000); // every 5 minutes

  initCache();
}

CloudScanner::~CloudScanner() {
  if (m_cacheDb.isOpen())
    m_cacheDb.close();
}

void CloudScanner::initCache() {
  m_cacheDb = QSqlDatabase::addDatabase("QSQLITE", "cloud_cache");
  m_cacheDb.setDatabaseName(cacheDbPath());

  if (!m_cacheDb.open()) {
    qWarning() << "Failed to open cloud cache database:" << m_cacheDb.lastError().text();
    return;
  }

  QSqlQuery q(m_cacheDb);
  q.exec(
      "CREATE TABLE IF NOT EXISTS threat_cache ("
      "  hash TEXT NOT NULL,"
      "  source TEXT NOT NULL,"
      "  threat_name TEXT,"
      "  last_checked TEXT NOT NULL,"
      "  json_data TEXT,"
      "  PRIMARY KEY (hash, source)"
      ")");
  if (q.lastError().isValid())
    qWarning() << "Cloud cache table creation error:" << q.lastError().text();
}

QString CloudScanner::cacheDbPath() const {
  QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
  QDir().mkpath(appData);
  return appData + "/cloud_cache.db";
}

bool CloudScanner::isCacheFresh(const QDateTime &lastChecked) const {
  return lastChecked.isValid() && lastChecked.secsTo(QDateTime::currentDateTime()) < 86400;
}

CacheEntry CloudScanner::getCached(const QString &hash, const QString &source) {
  CacheEntry entry;
  QSqlQuery q(m_cacheDb);
  q.prepare("SELECT threat_name, last_checked, json_data FROM threat_cache "
            "WHERE hash = :hash AND source = :source");
  q.bindValue(":hash", hash);
  q.bindValue(":source", source);
  if (q.exec() && q.next()) {
    entry.hash = hash;
    entry.source = source;
    entry.threatName = q.value(0).toString();
    entry.lastChecked = QDateTime::fromString(q.value(1).toString(), Qt::ISODate);
    entry.jsonData = q.value(2).toString();
  }
  return entry;
}

void CloudScanner::storeCache(const QString &hash, const QString &source,
                               const QString &threatName, const QString &jsonData) {
  QSqlQuery q(m_cacheDb);
  q.prepare(
      "INSERT OR REPLACE INTO threat_cache (hash, source, threat_name, last_checked, json_data) "
      "VALUES (:hash, :source, :threat, :checked, :json)");
  q.bindValue(":hash", hash);
  q.bindValue(":source", source);
  q.bindValue(":threat", threatName);
  q.bindValue(":checked", QDateTime::currentDateTime().toString(Qt::ISODate));
  q.bindValue(":json", jsonData);
  if (!q.exec())
    qWarning() << "Cloud cache store error:" << q.lastError().text();
}

QString CloudScanner::sha256File(const QString &path) {
  QFile f(path);
  if (!f.open(QIODevice::ReadOnly))
    return {};
  QCryptographicHash h(QCryptographicHash::Sha256);
  if (!h.addData(&f))
    return {};
  return h.result().toHex();
}

void CloudScanner::enqueueFile(const QString &filePath) {
  QString hash = sha256File(filePath);
  if (hash.isEmpty()) {
    emit fileResult(filePath, false, {}, {});
    return;
  }

  auto it = m_hashChecks.find(hash);
  if (it != m_hashChecks.end()) {
    it->paths.append(filePath);
    return;
  }

  HashCheck hc;
  hc.paths.append(filePath);
  hc.pendingSources = 0;
  hc.detected = false;
  m_hashChecks[hash] = hc;

  // Dispatch checks for each source
  if (!SettingsManager::instance().getCloudEnabled())
    return finalizeHash(hash, false, {}, {});

  int sources = 0;

  // MalwareBazaar
  CacheEntry mbCached = getCached(hash, "MalwareBazaar");
  if (!mbCached.isValid() || !isCacheFresh(mbCached.lastChecked)) {
    CloudRequest mbReq;
    mbReq.hash = hash;
    mbReq.filePath = filePath;
    mbReq.pid = 0;
    mbReq.type = CloudRequest::MalwareBazaar;
    m_mbQueue.enqueue(mbReq);
    if (!m_mbTimer.isActive())
      processMbQueue();
    sources++;
  } else if (!mbCached.threatName.isEmpty()) {
    emit cloudThreatFound(filePath, mbCached.threatName, "MalwareBazaar");
    finalizeHash(hash, true, mbCached.threatName, "MalwareBazaar");
    return;
  }

  // CIRCL
  CacheEntry circlCached = getCached(hash, "CIRCL");
  if (!circlCached.isValid() || !isCacheFresh(circlCached.lastChecked)) {
    QUrl circlUrl(QString("https://hashlookup.circl.lu/lookup/sha256/%1").arg(hash));
    QNetworkRequest circlRequest(circlUrl);
    circlRequest.setTransferTimeout(15000);
    QNetworkReply *circlReply = m_networkManager.get(circlRequest);
    connect(circlReply, &QNetworkReply::finished, this,
            [this, circlReply, filePath, hash]() {
              onCirclFinished(circlReply, filePath, hash, 0);
            });
    sources++;
  } else if (!circlCached.threatName.isEmpty()) {
    emit cloudThreatFound(filePath, circlCached.threatName, "CIRCL");
    finalizeHash(hash, true, circlCached.threatName, "CIRCL");
    return;
  }

  // VirusTotal (only with API key)
  if (!SettingsManager::instance().getCloudApiKey().isEmpty()) {
    CacheEntry vtCached = getCached(hash, "VirusTotal");
    if (!vtCached.isValid() || !isCacheFresh(vtCached.lastChecked)) {
      if (m_vtRateTimer.remainingTime() == -1)
        sendVtRequest(hash, filePath, 0);
      else
        m_vtQueue.enqueue({hash, filePath, 0, CloudRequest::VirusTotal});
      sources++;
    } else if (!vtCached.threatName.isEmpty()) {
      emit cloudThreatFound(filePath, vtCached.threatName, "VirusTotal");
      finalizeHash(hash, true, vtCached.threatName, "VirusTotal");
      return;
    }
  }

  hc.pendingSources = sources;
  m_hashChecks[hash] = hc;

  if (sources == 0)
    finalizeHash(hash, false, {}, {});
}

void CloudScanner::enqueueFiles(const QStringList &filePaths) {
  for (const QString &fp : filePaths)
    enqueueFile(fp);
}

void CloudScanner::enqueueDir(const QString &dirPath) {
  QDirIterator it(dirPath, QDir::Files | QDir::NoDotAndDotDot,
                  QDirIterator::Subdirectories);
  while (it.hasNext())
    enqueueFile(it.next());
}

void CloudScanner::clearPending() {
  m_hashChecks.clear();
  m_mbQueue.clear();
  m_vtQueue.clear();
  m_pendingHashes.clear();
}

int CloudScanner::pendingCount() const {
  return m_hashChecks.size();
}

void CloudScanner::finalizeHash(const QString &hash, bool sourceDetected,
                                const QString &threatName, const QString &source) {
  auto it = m_hashChecks.find(hash);
  if (it == m_hashChecks.end())
    return;

  if (sourceDetected) {
    it->detected = true;
    it->threatName = threatName;
    it->detectionSource = source;
  }

  it->pendingSources--;
  if (it->pendingSources > 0)
    return;

  for (const QString &fp : it->paths)
    emit fileResult(fp, it->detected, it->threatName, it->detectionSource);

  m_hashChecks.remove(hash);
}

void CloudScanner::cleanupStaleEntries() {
  QStringList stale;
  for (auto it = m_hashChecks.begin(); it != m_hashChecks.end(); ++it) {
    if (it->pendingSources > 0) {
      it->pendingSources = 0;
      stale.append(it.key());
    }
  }
  for (const auto &hash : stale) {
    m_pendingHashes.remove(hash);
    finalizeHash(hash, false, QString(), QString());
  }
}

void CloudScanner::checkHash(const QString &hash, const QString &filePath, int pid) {
  if (!SettingsManager::instance().getCloudEnabled())
    return;

  if (m_pendingHashes.contains(hash))
    return;
  m_pendingHashes.insert(hash);

  int freshCacheHits = 0;

  CacheEntry mbCached = getCached(hash, "MalwareBazaar");
  if (!mbCached.isValid() || !isCacheFresh(mbCached.lastChecked)) {
    CloudRequest mbReq;
    mbReq.hash = hash;
    mbReq.filePath = filePath;
    mbReq.pid = pid;
    mbReq.type = CloudRequest::MalwareBazaar;
    m_mbQueue.enqueue(mbReq);
    if (!m_mbTimer.isActive())
      processMbQueue();
  } else {
    freshCacheHits++;
    if (!mbCached.threatName.isEmpty())
      emit cloudThreatFound(filePath, mbCached.threatName, "MalwareBazaar", pid);
  }

  CacheEntry circlCached = getCached(hash, "CIRCL");
  if (!circlCached.isValid() || !isCacheFresh(circlCached.lastChecked)) {
    QUrl circlUrl(
        QString("https://hashlookup.circl.lu/lookup/sha256/%1").arg(hash));
    QNetworkRequest circlRequest(circlUrl);
    circlRequest.setTransferTimeout(15000);
    QNetworkReply *circlReply = m_networkManager.get(circlRequest);
    connect(circlReply, &QNetworkReply::finished, this,
            [this, circlReply, filePath, hash, pid]() {
              onCirclFinished(circlReply, filePath, hash, pid);
            });
  } else {
    freshCacheHits++;
    if (!circlCached.threatName.isEmpty())
      emit cloudThreatFound(filePath, circlCached.threatName, "CIRCL", pid);
  }

  QString vtKey = SettingsManager::instance().getCloudApiKey();
  if (!vtKey.isEmpty()) {
    CacheEntry vtCached = getCached(hash, "VirusTotal");
    if (!vtCached.isValid() || !isCacheFresh(vtCached.lastChecked)) {
      if (m_vtRateTimer.remainingTime() == -1)
        sendVtRequest(hash, filePath, pid);
      else
        m_vtQueue.enqueue({hash, filePath, pid, CloudRequest::VirusTotal});
    } else {
      freshCacheHits++;
      if (!vtCached.threatName.isEmpty())
        emit cloudThreatFound(filePath, vtCached.threatName, "VirusTotal", pid);
    }
  }

  int totalSources = vtKey.isEmpty() ? 2 : 3;
  if (freshCacheHits >= totalSources)
    m_pendingHashes.remove(hash);
}

void CloudScanner::checkCacheOnly(const QString &hash, const QString &filePath, int pid) {
  if (!SettingsManager::instance().getCloudEnabled())
    return;

  CacheEntry mbCached = getCached(hash, "MalwareBazaar");
  if (mbCached.isValid() && isCacheFresh(mbCached.lastChecked) && !mbCached.threatName.isEmpty()) {
    emit cloudThreatFound(filePath, mbCached.threatName, "MalwareBazaar", pid);
    return;
  }

  CacheEntry circlCached = getCached(hash, "CIRCL");
  if (circlCached.isValid() && isCacheFresh(circlCached.lastChecked) && !circlCached.threatName.isEmpty()) {
    emit cloudThreatFound(filePath, circlCached.threatName, "CIRCL", pid);
    return;
  }

  CacheEntry vtCached = getCached(hash, "VirusTotal");
  if (vtCached.isValid() && isCacheFresh(vtCached.lastChecked) && !vtCached.threatName.isEmpty()) {
    emit cloudThreatFound(filePath, vtCached.threatName, "VirusTotal", pid);
  }
}

void CloudScanner::sendVtRequest(const QString &hash, const QString &filePath, int pid) {
  QString vtKey = SettingsManager::instance().getCloudApiKey();
  if (vtKey.isEmpty())
    return;

  QUrl vtUrl(QString("https://www.virustotal.com/api/v3/files/%1").arg(hash));
  QNetworkRequest vtRequest(vtUrl);
  vtRequest.setRawHeader("x-apikey", vtKey.toUtf8());
  vtRequest.setHeader(QNetworkRequest::UserAgentHeader, "Entropy-AV/1.0");
  vtRequest.setTransferTimeout(20000);
  QNetworkReply *vtReply = m_networkManager.get(vtRequest);
  connect(vtReply, &QNetworkReply::finished, this,
          [this, vtReply, filePath, hash, pid]() {
            onVirusTotalFinished(vtReply, filePath, hash, pid);
          });

  m_vtRateTimer.start();
}

void CloudScanner::processMbQueue() {
  if (m_mbQueue.isEmpty())
    return;

  CloudRequest req = m_mbQueue.dequeue();

  QUrl mbUrl("https://mb-api.abuse.ch/api/v1/");
  QNetworkRequest mbRequest(mbUrl);
  mbRequest.setHeader(QNetworkRequest::ContentTypeHeader,
                      "application/x-www-form-urlencoded");
  mbRequest.setTransferTimeout(20000);

  QUrlQuery params;
  params.addQueryItem("query", "get_info");
  params.addQueryItem("hash", req.hash);

  QNetworkReply *mbReply = m_networkManager.post(
      mbRequest, params.toString(QUrl::FullyEncoded).toUtf8());
  connect(mbReply, &QNetworkReply::finished, this,
          [this, mbReply, filePath = req.filePath, hash = req.hash,
           pid = req.pid]() {
            m_pendingHashes.remove(hash);
            onMalwareBazaarFinished(mbReply, filePath, hash, pid);
          });

  if (!m_mbQueue.isEmpty())
    m_mbTimer.start(1200);
}

void CloudScanner::processVtQueue() {
  if (m_vtQueue.isEmpty())
    return;

  CloudRequest req = m_vtQueue.dequeue();
  sendVtRequest(req.hash, req.filePath, req.pid);
}

void CloudScanner::onMalwareBazaarFinished(QNetworkReply *reply,
                                           const QString &filePath,
                                           const QString &hash,
                                           int pid) {
  reply->deleteLater();
  if (reply->error() != QNetworkReply::NoError) {
    qDebug() << "MalwareBazaar error:" << reply->errorString();
    finalizeHash(hash, false, {}, {});
    m_pendingHashes.remove(hash);
    return;
  }

  QByteArray rawData = reply->readAll();
  QJsonDocument doc = QJsonDocument::fromJson(rawData);
  QJsonObject obj = doc.object();

  if (obj["query_status"].toString() == "ok") {
    m_mbEverWorked = true;
    QJsonArray data = obj["data"].toArray();
    if (!data.isEmpty()) {
      QJsonObject entry = data[0].toObject();
      QString threatName = entry["signature"].toString();
      if (threatName.isEmpty())
        threatName = "Cloud.MalwareBazaar.Generic";

      m_mbDetections++;
      storeCache(hash, "MalwareBazaar", threatName, QString::fromUtf8(rawData));
      emit cloudThreatFound(filePath, threatName, "MalwareBazaar", pid);
      finalizeHash(hash, true, threatName, "MalwareBazaar");
      m_pendingHashes.remove(hash);
      return;
    }
    storeCache(hash, "MalwareBazaar", QString(), QString::fromUtf8(rawData));
  }

  finalizeHash(hash, false, {}, {});
  m_pendingHashes.remove(hash);
}

void CloudScanner::onCirclFinished(QNetworkReply *reply,
                                   const QString &filePath,
                                   const QString &hash,
                                   int pid) {
  reply->deleteLater();
  if (reply->error() != QNetworkReply::NoError) {
    finalizeHash(hash, false, {}, {});
    m_pendingHashes.remove(hash);
    return;
  }

  QByteArray rawData = reply->readAll();
  QJsonDocument doc = QJsonDocument::fromJson(rawData);
  QJsonObject obj = doc.object();
  QString threatName;

  if (!obj.isEmpty() && obj.contains("malware-ba")) {
    threatName = obj["KnownMalicious"].toString();
    if (threatName.isEmpty()) {
      QJsonArray parents = obj["parents"].toArray();
      if (!parents.isEmpty())
        threatName = "Cloud.CIRCL." + parents[0].toString();
      else
        threatName = "Cloud.CIRCL.Suspicious";
    } else {
      threatName = "Cloud.CIRCL." + threatName;
    }
  }

  storeCache(hash, "CIRCL", threatName, QString::fromUtf8(rawData));

  if (!threatName.isEmpty()) {
    emit cloudThreatFound(filePath, threatName, "CIRCL Hashlookup", pid);
    finalizeHash(hash, true, threatName, "CIRCL");
    m_pendingHashes.remove(hash);
    return;
  }

  finalizeHash(hash, false, {}, {});
  m_pendingHashes.remove(hash);
}

void CloudScanner::onVirusTotalFinished(QNetworkReply *reply,
                                        const QString &filePath,
                                        const QString &hash,
                                        int pid) {
  reply->deleteLater();
  if (reply->error() != QNetworkReply::NoError) {
    finalizeHash(hash, false, {}, {});
    m_pendingHashes.remove(hash);
    return;
  }

  QByteArray rawData = reply->readAll();
  QJsonDocument doc = QJsonDocument::fromJson(rawData);
  QJsonObject obj = doc.object();
  QJsonObject data = obj["data"].toObject();
  QJsonObject attributes = data["attributes"].toObject();
  QJsonObject stats = attributes["last_analysis_stats"].toObject();

  m_vtChecked = true;
  int malicious = stats["malicious"].toInt(0);
  int suspicious = stats["suspicious"].toInt(0);
  QString threatName;

  if (malicious > 0) {
    QJsonObject results = attributes["last_analysis_results"].toObject();
    for (auto it = results.begin(); it != results.end(); ++it) {
      QJsonObject engineResult = it.value().toObject();
      if (engineResult["category"].toString() == "malicious") {
        threatName = engineResult["result"].toString();
        break;
      }
    }
    if (threatName.isEmpty())
      threatName = "Cloud.VirusTotal.Malicious";
  }

  storeCache(hash, "VirusTotal", threatName, QString::fromUtf8(rawData));

  if (malicious > 0) {
    m_vtDetections++;
    emit cloudThreatFound(
        filePath,
        QString("Cloud.VirusTotal.Malicious (%1 engines)").arg(malicious),
        "VirusTotal", pid);
    finalizeHash(hash, true,
                 QString("Cloud.VirusTotal.Malicious (%1 engines)").arg(malicious),
                 "VirusTotal");
    m_pendingHashes.remove(hash);
    return;
  }

  finalizeHash(hash, false, {}, {});
  m_pendingHashes.remove(hash);
}

int CloudScanner::mbDetectionCount() {
  return instance().m_mbDetections.load();
}

int CloudScanner::vtDetectionCount() {
  return instance().m_vtDetections.load();
}

bool CloudScanner::vtConfigured() {
  return !SettingsManager::instance().getCloudApiKey().isEmpty();
}

bool CloudScanner::mbEverWorked() {
  return instance().m_mbEverWorked.load();
}

void CloudScanner::resetCounters() {
  instance().m_mbDetections = 0;
  instance().m_vtDetections = 0;
  instance().m_mbEverWorked = false;
}
