// SPDX-License-Identifier: GPL-3.0-or-later

#include "UpdateManager.hpp"
#include "CVDExtractor.hpp"
#include "SignatureDatabase.hpp"
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryFile>
#include <QTimer>

static QString unpackCvdToDir(const QString &cvdPath, const QString &targetDir) {
  CVDExtractor extractor;
  if (extractor.extractCVD(cvdPath, targetDir))
    return {};
  return extractor.getLastError();
}

UpdateManager &UpdateManager::instance() {
  static UpdateManager instance;
  return instance;
}

UpdateManager::UpdateManager(QObject *parent) : QObject(parent), m_updating(false), m_batchMode(false) {
  QString appDataPath =
      QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
  QDir().mkpath(appDataPath + "/db");
  dbPath = appDataPath + "/db";

  m_autoTimer.setSingleShot(false);
  connect(&m_autoTimer, &QTimer::timeout, this, [this]() {
    checkAndUpdate(true);
  });
}

void UpdateManager::setMirrors(const QStringList &mirrorBases) {
  m_mirrorBases.clear();
  for (QString url : mirrorBases) {
    if (url.endsWith(".cvd", Qt::CaseInsensitive)) {
      int slash = url.lastIndexOf('/');
      if (slash > 0) url = url.left(slash);
    }
    if (!m_mirrorBases.contains(url))
      m_mirrorBases.append(url);
  }
  if (m_mirrorBases.isEmpty()) {
    m_mirrorBases << "https://database.clamav.net"
                   << "https://files.clamav.net"
                   << "https://ftp.uni-hannover.de/clamav";
  }
}

void UpdateManager::startAutoUpdate(int intervalMs) {
  m_autoTimer.start(intervalMs);
  QTimer::singleShot(5000, this, [this]() {
    checkAndUpdate(true);
  });
}

void UpdateManager::stopAutoUpdate() {
  m_autoTimer.stop();
}

void UpdateManager::checkAndUpdate(bool silent) {
  if (m_updating) {
    if (!silent)
      emit updateFinished(false, tr("Update already in progress."));
    return;
  }

  // For silent (auto-update), throttle: skip if last check < 6h
  if (silent) {
    if (m_lastAutoUpdate.isValid() &&
        m_lastAutoUpdate.secsTo(QDateTime::currentDateTime()) < 21600) {
      qDebug() << "Auto-update: skipped (last check < 6h ago)";
      return;
    }
  } else {
    // For manual checks, skip if local file is < 7 days old
    DatabaseStatus status = getDatabaseStatus();
    if (status == Updated) {
      emit updateFinished(true, tr("Database is already up to date."));
      return;
    }
  }

  qDebug() << "Auto-update: database is" << getStatusString()
           << "- starting update...";

  if (m_mirrorBases.isEmpty()) {
    m_mirrorBases << "https://database.clamav.net"
                   << "https://files.clamav.net"
                   << "https://ftp.uni-hannover.de/clamav";
  }

  m_mirrorIndex = 0;
  m_currentPhase = PhaseMain;
  m_updatedFiles.clear();
  m_batchMode = true;

  tryMirrorInternal();
}

QString UpdateManager::currentFileUrl() const {
  if (m_mirrorIndex >= m_mirrorBases.size()) return {};
  QString file = (m_currentPhase == PhaseMain) ? "main.cvd" : "daily.cvd";
  return m_mirrorBases[m_mirrorIndex] + "/" + file;
}

void UpdateManager::onMirrorResult(bool ok, const QString &msg) {
  if (!m_batchMode) {
    m_updating = false;
    emit updateFinished(ok, msg);
    return;
  }

  if (ok) {
    m_updatedFiles.append(m_currentPhase == PhaseMain ? "main.cvd" : "daily.cvd");

    if (m_currentPhase == PhaseMain) {
      qDebug() << "Auto-update: main.cvd OK, now downloading daily.cvd...";
      m_currentPhase = PhaseDaily;
      m_mirrorIndex = 0;
      m_updating = false;
      tryMirrorInternal();
    } else {
      qDebug() << "Auto-update: daily.cvd OK, update complete.";
      finishUpdate(true, tr("Database updated (%1).")
                              .arg(m_updatedFiles.join(", ")));
    }
  } else {
    m_mirrorIndex++;
    m_updating = false;
    tryMirrorInternal();
  }
}

void UpdateManager::tryMirrorInternal() {
  if (m_mirrorIndex >= m_mirrorBases.size()) {
    if (m_currentPhase == PhaseMain)
      finishUpdate(false, tr("All mirrors failed (main.cvd)."));
    else
      finishUpdate(true, tr("Database partially updated (%1). Daily update failed.")
                              .arg(m_updatedFiles.join(", ")));
    return;
  }

  QString url = currentFileUrl();
  qDebug() << "Auto-update: trying" << (m_currentPhase == PhaseMain ? "main" : "daily")
           << "from mirror" << m_mirrorIndex;
  updateFromOnline(url);
}

void UpdateManager::finishUpdate(bool ok, const QString &msg) {
  m_batchMode = false;
  m_updating = false;
  m_currentPhase = PhaseDone;
  if (ok) m_lastAutoUpdate = QDateTime::currentDateTime();
  emit updateFinished(ok, msg);
}

QDate UpdateManager::getDatabaseDate() const {
  QString mainCvd = dbPath + "/main.cvd";
  QFileInfo info(mainCvd);
  if (!info.exists()) {
    QFileInfo ndbInfo(dbPath + "/main.ndb");
    if (!ndbInfo.exists())
      return QDate();
    return ndbInfo.lastModified().date();
  }
  return info.lastModified().date();
}

UpdateManager::DatabaseStatus UpdateManager::getDatabaseStatus() const {
  QDate fileDate = getDatabaseDate();
  if (!fileDate.isValid())
    return Obsolete;

  qint64 days = fileDate.daysTo(QDate::currentDate());
  if (days < 7)
    return Updated;
  if (days < 30)
    return Outdated;
  return Obsolete;
}

QString UpdateManager::getStatusString() const {
  switch (getDatabaseStatus()) {
  case Updated:
    return "Updated (Excellent)";
  case Outdated:
    return "Outdated (Warning: > 7 days)";
  case Obsolete:
    return "Obsolete (Danger: Missing or Very Old)";
  default:
    return "Unknown";
  }
}

void UpdateManager::updateFromLocalFile(const QString &sourcePath) {
  if (m_updating) {
    emit updateFinished(false, tr("Update already in progress."));
    return;
  }
  m_updating = true;
  emit updateStarted();

  QFileInfo src(sourcePath);
  if (!src.exists()) {
    m_updating = false;
    emit updateFinished(false, "Source file does not exist: " + sourcePath);
    return;
  }

  QDir dir(dbPath);
  if (!dir.exists())
    dir.mkpath(dbPath);

  QString fileName = src.fileName();
  QString targetPath = dbPath + "/" + fileName;

  if (!fileName.endsWith(".cvd") && !fileName.endsWith(".cld"))
    targetPath = dbPath + "/main.cvd";

  if (QFile::exists(targetPath))
    QFile::remove(targetPath);

  if (!QFile::copy(sourcePath, targetPath)) {
    m_updating = false;
    emit updateFinished(false, "Failed to copy file to: " + dbPath);
    return;
  }

  QString err = unpackCvdToDir(targetPath, dbPath);
  m_updating = false;
  if (err.isEmpty()) {
    emit updateFinished(
        true,
        QString("Database updated successfully from local file.\n"
                "Location: %1\nSize: %2 MB")
            .arg(targetPath)
            .arg(src.size() / (1024 * 1024)));
  } else {
    emit updateFinished(
        true,
        QString("Database copied (Size: %1 MB).\nWarning: %2\n"
                "Location: %3")
            .arg(src.size() / (1024 * 1024))
            .arg(err)
            .arg(targetPath));
  }
}

bool isCommandAvailable(const QString &cmd) {
  QProcess process;
  process.start(cmd, {"--version"});
  return process.waitForFinished(500) && process.exitCode() == 0;
}

void UpdateManager::updateFromOnline(const QString &url) {
  if (m_updating) {
    emit updateFinished(false, tr("Update already in progress."));
    return;
  }
  m_updating = true;
  emit updateStarted();

  QString fileName = QFileInfo(url).fileName();
  if (fileName.isEmpty())
    fileName = "update.cvd";

  qDebug() << "Starting download from:" << url;

  QString tempPath =
      QStandardPaths::writableLocation(QStandardPaths::TempLocation) + "/" +
      fileName;

  if (QFile::exists(tempPath))
    QFile::remove(tempPath);

  QString downloader;
  QStringList args;

  if (isCommandAvailable("curl")) {
    downloader = "curl";
    args << "-L" << "-f" << "-o" << tempPath << "--connect-timeout" << "60"
         << "--max-time" << "900" << "-H" << "User-Agent: ClamAV/1.0"
         << "--progress-bar" << url;
  } else if (isCommandAvailable("wget")) {
    downloader = "wget";
    args << "-O" << tempPath << "--timeout=60" << "--max-time=900"
         << "--user-agent=ClamAV/1.0" << "--no-check-certificate" << url;
  } else {
    updateFromOnlineNative(url);
    return;
  }

  QProcess *process = new QProcess(this);
  process->setProgram(downloader);
  process->setArguments(args);

  auto finishDownload = [this, process, tempPath, downloader]() {
    int exitCode = process->exitCode();
    if (exitCode != 0 || process->exitStatus() != QProcess::NormalExit) {
      QString error = process->readAllStandardError();
      QFile::remove(tempPath);
      process->deleteLater();
      onMirrorResult(false, QString("%1 download failed (exit: %2).\n%3")
                                .arg(downloader)
                                .arg(exitCode)
                                .arg(error));
      return;
    }

    QFileInfo info(tempPath);
    if (!info.exists() || info.size() < 1000) {
      QFile::remove(tempPath);
      process->deleteLater();
      onMirrorResult(false, "Downloaded file is too small.");
      return;
    }

    // Verify it's a valid CVD file
    QFile checkFile(tempPath);
    if (checkFile.open(QIODevice::ReadOnly)) {
      QByteArray header = checkFile.peek(12);
      checkFile.close();
      if (header.contains('<') || header.contains("<!DOCTYPE") ||
          header.contains("HTML")) {
        QFile::remove(tempPath);
        process->deleteLater();
        onMirrorResult(false, "Server returned HTML (blocked).");
        return;
      }
    }

    QString targetPath = dbPath + "/" + info.fileName();
    if (QFile::exists(targetPath))
      QFile::remove(targetPath);
    if (!QFile::copy(tempPath, targetPath)) {
      QFile::remove(tempPath);
      process->deleteLater();
      onMirrorResult(false, "Failed to install database.");
      return;
    }

    QString err = unpackCvdToDir(targetPath, dbPath);
    QFile::remove(tempPath);
    process->deleteLater();

    if (err.isEmpty()) {
      onMirrorResult(true, QString("Database updated (%1, %2 MB)")
                                .arg(downloader)
                                .arg(info.size() / (1024 * 1024)));
    } else {
      onMirrorResult(true, QString("Database downloaded (%1 MB). %2")
                                .arg(info.size() / (1024 * 1024))
                                .arg(err));
    }
  };

  connect(process,
          QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
          this, finishDownload);
  process->start();
}

void UpdateManager::updateFromOnlineNative(const QString &urlString) {
  emit updateStarted();

  QUrl url(urlString);
  if (!url.isValid()) {
    m_updating = false;
    onMirrorResult(false, "Invalid URL: " + urlString);
    return;
  }

  QString fileName = QFileInfo(urlString).fileName();
  if (fileName.isEmpty())
    fileName = "update.cvd";

  QString tempPath =
      QStandardPaths::writableLocation(QStandardPaths::TempLocation) + "/" +
      fileName;

  QFile *downloadFile = new QFile(tempPath);
  if (!downloadFile->open(QIODevice::WriteOnly)) {
    m_updating = false;
    onMirrorResult(
        false, "Could not create temporary file: " + downloadFile->errorString());
    delete downloadFile;
    return;
  }

  QNetworkRequest request(url);
  request.setHeader(QNetworkRequest::UserAgentHeader, "Entropy-AV/1.0");

  QNetworkReply *reply = networkManager.get(request);

  connect(reply, &QNetworkReply::downloadProgress, this,
          &UpdateManager::progress);

  connect(reply, &QNetworkReply::readyRead, this,
          [reply, downloadFile]() {
            QByteArray data = reply->readAll();
            if (!data.isEmpty())
              downloadFile->write(data);
          });

  auto finishNative = [this, reply, downloadFile, tempPath]() {
    downloadFile->flush();
    downloadFile->close();

    QFileInfo info(tempPath);
    if (reply->error() != QNetworkReply::NoError) {
      QString err = reply->errorString();
      QFile::remove(tempPath);
      delete downloadFile;
      reply->deleteLater();
      onMirrorResult(false, "Download failed: " + err);
      return;
    }

    if (!info.exists() || info.size() == 0) {
      QFile::remove(tempPath);
      delete downloadFile;
      reply->deleteLater();
      onMirrorResult(false, "Downloaded file is empty.");
      return;
    }

    QString targetPath = dbPath + "/" + info.fileName();
    if (QFile::exists(targetPath))
      QFile::remove(targetPath);

    if (QFile::copy(tempPath, targetPath)) {
      QString err = unpackCvdToDir(targetPath, dbPath);
      if (err.isEmpty()) {
        onMirrorResult(true, QString("Database updated (%1 KB)")
                                  .arg(info.size() / 1024));
      } else {
        onMirrorResult(true, QString("Database downloaded (%1 KB). %2")
                                  .arg(info.size() / 1024)
                                  .arg(err));
      }
    } else {
      onMirrorResult(false, "Failed to install database.");
    }

    QFile::remove(tempPath);
    delete downloadFile;
    reply->deleteLater();
  };

  connect(reply, &QNetworkReply::finished, this, finishNative);
}
