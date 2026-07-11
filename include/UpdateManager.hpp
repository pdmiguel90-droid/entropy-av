// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef UPDATEMANAGER_HPP
#define UPDATEMANAGER_HPP

#include <QDate>
#include <QDateTime>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>

bool isCommandAvailable(const QString &cmd);

class UpdateManager : public QObject {
  Q_OBJECT
public:
  static UpdateManager &instance();
  explicit UpdateManager(QObject *parent = nullptr);

  enum DatabaseStatus {
    Updated,
    Outdated,
    Obsolete,
    Unknown
  };
  Q_ENUM(DatabaseStatus)

  void updateFromLocalFile(const QString &sourcePath);
  void updateFromOnline(const QString &url);

  void setMirrors(const QStringList &mirrorBases);
  void startAutoUpdate(int intervalMs = 86400000);
  void stopAutoUpdate();
  void checkAndUpdate(bool silent = false);

  QDate getDatabaseDate() const;
  DatabaseStatus getDatabaseStatus() const;
  QString getStatusString() const;

signals:
  void updateStarted();
  void updateFinished(bool success, const QString &message);
  void progress(qint64 bytesReceived, qint64 bytesTotal);

private:
  void updateFromOnlineNative(const QString &url);
  void tryMirrorInternal();
  void onMirrorResult(bool ok, const QString &msg);
  void finishUpdate(bool ok, const QString &msg);
  QString currentFileUrl() const;
  QNetworkAccessManager networkManager;
  QString dbPath;
  class QTemporaryFile *tempDownloadFile = nullptr;
  QTimer m_autoTimer;
  QStringList m_mirrorBases;
  bool m_updating = false;
  bool m_batchMode = false;
  int m_mirrorIndex = 0;
  QStringList m_updatedFiles;
  QDateTime m_lastAutoUpdate;

  enum Phase { PhaseMain, PhaseDaily, PhaseDone };
  Phase m_currentPhase = PhaseDone;
};

#endif // UPDATEMANAGER_HPP
