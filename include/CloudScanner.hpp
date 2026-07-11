// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef CLOUDSCANNER_HPP
#define CLOUDSCANNER_HPP

#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QObject>
#include <QSet>
#include <QString>
#include <QTimer>
#include <QQueue>
#include <QUrlQuery>
#include <QSqlDatabase>
#include <QDateTime>
#include <QMap>

struct CloudRequest {
  QString hash;
  QString filePath;
  int pid = 0;
  enum Type { MalwareBazaar, VirusTotal, Circl };
  Type type;
};

struct CacheEntry {
  QString hash;
  QString source;
  QString threatName;
  QDateTime lastChecked;
  QString jsonData;
  bool isValid() const { return !hash.isEmpty(); }
};

class CloudScanner : public QObject {
  Q_OBJECT
public:
  static CloudScanner &instance();
  explicit CloudScanner(QObject *parent = nullptr);
  ~CloudScanner();

  // Original: fire-and-forget HTTP lookup for all sources
  Q_INVOKABLE void checkHash(const QString &hash, const QString &filePath, int pid = 0);

  // Local cache only — no HTTP calls (safe for bulk scanning)
  void checkCacheOnly(const QString &hash, const QString &filePath, int pid = 0);

  // Batch cloud-checking API (used by CloudPage)
  void enqueueFile(const QString &filePath);
  void enqueueFiles(const QStringList &filePaths);
  void enqueueDir(const QString &dirPath);
  void clearPending();
  int pendingCount() const;

  // Status
  static int mbDetectionCount();
  static int vtDetectionCount();
  static bool vtConfigured();
  static bool mbEverWorked();
  static void resetCounters();

signals:
  void cloudThreatFound(const QString &filePath, const QString &threatName,
                        const QString &source, int pid = 0);

  // Per-file result from batch API
  void fileResult(const QString &filePath, bool detected,
                  const QString &threatName, const QString &source);

private slots:
  void onMalwareBazaarFinished(QNetworkReply *reply, const QString &filePath,
                               const QString &hash, int pid);
  void onCirclFinished(QNetworkReply *reply, const QString &filePath,
                       const QString &hash, int pid);
  void onVirusTotalFinished(QNetworkReply *reply, const QString &filePath,
                            const QString &hash, int pid);
  void processMbQueue();
  void processVtQueue();

private:
  QNetworkAccessManager m_networkManager;
  QQueue<CloudRequest> m_mbQueue;
  QTimer m_mbTimer;

  // VT rate limiting (free tier: 4 req/min)
  QQueue<CloudRequest> m_vtQueue;
  QTimer m_vtRateTimer;
  void sendVtRequest(const QString &hash, const QString &filePath, int pid);

  QSet<QString> m_pendingHashes;

  // Cache
  QSqlDatabase m_cacheDb;
  void initCache();
  CacheEntry getCached(const QString &hash, const QString &source);
  void storeCache(const QString &hash, const QString &source,
                  const QString &threatName, const QString &jsonData);
  bool isCacheFresh(const QDateTime &lastChecked) const;
  QString cacheDbPath() const;

  // Per-file batch tracking
  struct HashCheck {
    QStringList paths;
    int pendingSources;
    bool detected;
    QString threatName;
    QString detectionSource;
  };
  QMap<QString, HashCheck> m_hashChecks;
  QString sha256File(const QString &path);
  void finalizeHash(const QString &hash, bool sourceDetected,
                    const QString &threatName, const QString &source);

  // Periodic cleanup for stale pending entries
  QTimer m_cleanupTimer;
  void cleanupStaleEntries();

  // Tracking
  std::atomic<int> m_mbDetections{0};
  std::atomic<int> m_vtDetections{0};
  std::atomic<bool> m_mbEverWorked{false};
  std::atomic<bool> m_vtChecked{false};
};

#endif // CLOUDSCANNER_HPP
