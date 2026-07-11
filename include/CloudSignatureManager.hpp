// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef CLOUDSIGNATUREMANAGER_HPP
#define CLOUDSIGNATUREMANAGER_HPP

#include <QObject>
#include <QVector>
#include <QSet>
#include <QMap>
#include <QString>
#include <QStringList>
#include <QSqlDatabase>
#include <QTimer>
#include <QNetworkAccessManager>
#include <QDateTime>

struct TriangulationRecord {
  QString hash;
  QString threatName;
  int sourceCount = 0;
  QStringList sources;
  QDateTime timestamp;
};

struct TriangulationState {
  QString hash;
  QString filePath;
  int pid = 0;
  bool mbDone = false;
  bool circlDone = false;
  bool vtDone = false;
  bool mbFound = false;
  bool circlFound = false;
  bool vtFound = false;
  QStringList sources;
  QString threatName;
};

class CloudSignatureManager : public QObject {
  Q_OBJECT
signals:
  void updated();
  void feedError(const QString &message);
  void hashTriangulated(const QString &hash, const QString &threatName,
                        int sourceCount, const QStringList &sources,
                        const QString &filePath, int pid);

public:
  static CloudSignatureManager &instance();

  bool isMalicious(const QString &hash) const;
  void addMaliciousHash(const QString &hash, const QString &name);
  QString getThreatName(const QString &hash) const;

  void load();
  void save();
  int count() const;
  int triangulationCacheCount() const;

  bool initialize();
  void updateFromOnline(const QString &url);

  // MalwareBazaar feed
  void startPeriodicFeed(int intervalMs = 21600000);
  void fetchRecentFromMB();
  QDateTime lastFeedUpdate() const { return m_lastFeedUpdate; }
  int feedTotalFetched() const { return m_feedTotal; }

  // Hash triangulation (check hash against MB + CIRCL + VT)
  void triangulateHash(const QString &hash, const QString &filePath,
                        int pid = 0);
  QVector<TriangulationRecord> getTriangulationHistory(int limit = 100);

  // URL reputation
  void startUrlFeed(int intervalMs = 21600000);
  void fetchRecentUrls();
  bool isMaliciousUrl(const QString &url) const;
  QString getUrlThreat(const QString &url) const;
  QDateTime lastUrlFeedUpdate() const { return m_lastUrlFeedUpdate; }
  int urlFeedCount() const { return m_urlFeedTotal; }

  // Malicious IP feed (ThreatFox / AbuseIPDB)
  void startIpFeed(int intervalMs = 21600000);
  void fetchRecentIps();
  bool isMaliciousIp(const QString &ip) const;
  QString getIpThreat(const QString &ip) const;
  QDateTime lastIpFeedUpdate() const { return m_lastIpFeedUpdate; }
  int ipFeedCount() const { return m_ipFeedTotal; }

private:
  explicit CloudSignatureManager(QObject *parent = nullptr);
  ~CloudSignatureManager();

  void queryMalwareBazaar(const QString &hash, const QString &filePath,
                           int pid);
  void queryCircl(const QString &hash, const QString &filePath, int pid);
  void queryVirusTotal(const QString &hash, const QString &filePath, int pid);
  void onMbTriangulationReply(const QString &hash, const QString &filePath,
                               int pid, QNetworkReply *reply);
  void onCirclTriangulationReply(const QString &hash, const QString &filePath,
                                  int pid, QNetworkReply *reply);
  void onVtTriangulationReply(const QString &hash, const QString &filePath,
                               int pid, QNetworkReply *reply);
  void finalizeTriangulation(const QString &hash);
  QString cachedTriangulation(const QString &hash) const;
  void cacheTriangulation(const QString &hash, const QString &threatName,
                           int sourceCount, const QString &sourcesJson);

  QSqlDatabase m_db;
  QString m_dbPath;
  QTimer m_feedTimer;
  QTimer m_urlFeedTimer;
  QTimer m_ipFeedTimer;
  QMap<QString, QString> m_maliciousIps;
  QDateTime m_lastIpFeedUpdate;
  int m_ipFeedTotal = 0;
  QNetworkAccessManager m_network;
  QNetworkAccessManager m_triNet;
  QDateTime m_lastFeedUpdate;
  int m_feedTotal = 0;
  QDateTime m_lastUrlFeedUpdate;
  int m_urlFeedTotal = 0;
  QMap<QString, TriangulationState> m_pendingTriangulations;
  QTimer m_cleanupTimer;
  void cleanupStaleTriangulations();
};

#endif // CLOUDSIGNATUREMANAGER_HPP
