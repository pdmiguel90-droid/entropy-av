// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef PROCESSKNOWLEDGEBASE_HPP
#define PROCESSKNOWLEDGEBASE_HPP

#include <QObject>
#include <QSet>
#include <QString>
#include <QNetworkAccessManager>
#include <QStringList>

class ProcessKnowledgeBase : public QObject {
  Q_OBJECT
public:
  static ProcessKnowledgeBase &instance();
  
  bool isTrusted(const QString &hash) const;
  bool isTrustedProcess(const QString &processPath) const;
  void addTrustedHash(const QString &hash);
  void removeTrustedHash(const QString &hash);

  void load();
  void loadTrustedList();
  void save();

  void checkOnline(const QString &hash, const QString &filePath);
  void downloadWhitelist(const QString &url);
  void updateFromOnline();
  bool isVerifying() const { return m_isVerifying; }
  
  int trustedHashCount() const { return m_trustedHashes.size(); }
  int trustedProcessCount() const { return m_trustedProcessPaths.size(); }
  int systemProcessCount() const { return m_systemProcesses.size(); }
  
  QStringList getTrustedHashes() const;
  void loadWhitelistFromFile(const QString &filePath);

signals:
  void verificationComplete(const QString &hash, bool isTrusted);
  void whitelistUpdated();
  void updateStatus(const QString &status);

private slots:
  void onWhitelistDownloadFinished();
  void onVirusTotalFinished(const QString &hash, QNetworkReply *reply);
  void onUpdateFinished();

private:
  explicit ProcessKnowledgeBase(QObject *parent = nullptr);
  ~ProcessKnowledgeBase() = default;
  
  void loadJsonWhitelist(const QString &filePath);
  
  QSet<QString> m_trustedHashes;
  QSet<QString> m_trustedProcessPaths;
  QStringList m_systemProcesses;
  QString m_dbPath;
  QNetworkAccessManager m_networkManager;
  bool m_isVerifying = false;
  QString m_virustotalApiKey;
};

#endif // PROCESSKNOWLEDGEBASE_HPP
