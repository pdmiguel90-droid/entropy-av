// SPDX-License-Identifier: GPL-3.0-or-later

#include "QuarantineManager.hpp"
#include <QDateTime>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>

QuarantineManager::QuarantineManager(QObject *parent) : QObject(parent) {
  // Use a standard location: ~/.local/share/Entropy-AV/Quarantine
  QString dataLocation =
      QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
  quarantineDir = QDir(dataLocation).filePath("Quarantine");
  ensureQuarantineDirExists();
  cleanupOldFiles();
}

void QuarantineManager::ensureQuarantineDirExists() {
  QDir dir(quarantineDir);
  if (!dir.exists()) {
    if (dir.mkpath(".")) {
      qDebug() << "Created quarantine directory:" << quarantineDir;
    } else {
      qWarning() << "Failed to create quarantine directory:" << quarantineDir;
    }
  }
}

bool QuarantineManager::quarantineFile(const QString &filePath,
                                       const QString &virusName) {
  QFileInfo fileInfo(filePath);
  if (!fileInfo.exists()) {
    lastError = "File does not exist: " + filePath;
    return false;
  }

  ensureQuarantineDirExists();

  // Construct new name: VirusName_Timestamp_OriginalName.infected
  // Sanitize name: remove non-alphanumeric chars
  auto sanitize = [](QString s) {
    QString res;
    for (QChar c : s) {
      if (c.isLetterOrNumber())
        res += c;
      else
        res += '_';
    }
    return res;
  };

  QString sVirus = sanitize(virusName);
  QString sFile = sanitize(fileInfo.fileName());
  QString timestamp = QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss");

  // Limit length to avoid filesystem errors (max 255 usually)
  if (sVirus.length() > 50)
    sVirus = sVirus.left(50);
  if (sFile.length() > 100)
    sFile = sFile.left(100);

  QString safeName =
      QString("%1_%2_%3.infected").arg(sVirus).arg(timestamp).arg(sFile);

  QString destPath = QDir(quarantineDir).filePath(safeName);

  qDebug() << "Quarantining" << filePath << "to" << destPath;

  // Try rename first, then copy/delete
  bool moved = false;
  if (QFile::rename(filePath, destPath)) {
    moved = true;
  } else {
    if (QFile::copy(filePath, destPath)) {
      if (QFile::remove(filePath)) {
        moved = true;
      } else {
        lastError = "Copied but failed to delete original: " + filePath;
        return false;
      }
    } else {
      lastError = "Failed to copy file to quarantine: " + destPath;
      return false;
    }
  }

  if (moved) {
    // Remove execution permissions
    QFile::setPermissions(destPath, QFile::ReadOwner | QFile::WriteOwner);
    return true;
  }

  return false;
}

void QuarantineManager::cleanupOldFiles() {
  QDir dir(quarantineDir);
  if (!dir.exists())
    return;
  QFileInfoList files = dir.entryInfoList(QDir::Files, QDir::Time);
  QDateTime cutoff = QDateTime::currentDateTime().addDays(-30);
  int removed = 0;
  for (const QFileInfo &fi : files) {
    if (fi.birthTime() < cutoff || fi.lastModified() < cutoff) {
      if (QFile::remove(fi.absoluteFilePath()))
        removed++;
    }
  }
  if (removed > 0)
    qDebug() << "Cleaned up" << removed << "old quarantine files";
}
