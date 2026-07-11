// SPDX-License-Identifier: GPL-3.0-or-later

#include "CVDExtractor.hpp"
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QProcess>
#include <cstring>

CVDExtractor::CVDExtractor() {}

bool CVDExtractor::extractWithSigtool(const QString &cvdPath,
                                      const QString &outputDir) {
  QProcess check;
  check.start("which", QStringList() << "sigtool");
  check.waitForFinished(1000);
  if (check.exitCode() != 0)
    return false;

  qInfo() << "sigtool is available. Using it for unpacking.";
  QProcess p;
  p.setWorkingDirectory(outputDir);
  p.start("sigtool", QStringList() << "--unpack" << cvdPath);
  if (p.waitForFinished(60000) && p.exitCode() == 0) {
    QProcess::execute("sh", QStringList()
                                << "-c"
                                << QString("find %1 -type f -exec chmod 644 {} +")
                                       .arg(outputDir));
    QProcess::execute("sh", QStringList()
                                << "-c"
                                << QString("find %1 -type d -exec chmod 755 {} +")
                                       .arg(outputDir));
    return true;
  }
  qWarning() << "sigtool failed:" << p.readAllStandardError();
  return false;
}

bool CVDExtractor::extractCVD(const QString &cvdPath,
                              const QString &outputDir) {
  QFile file(cvdPath);
  if (!file.open(QIODevice::ReadOnly)) {
    lastError = "Cannot open CVD file: " + cvdPath;
    return false;
  }

  QByteArray headerData = file.read(512);
  if (headerData.size() < 512) {
    lastError = "Invalid CVD file: header too small";
    return false;
  }

  CVDHeader header;
  memcpy(&header, headerData.data(), sizeof(CVDHeader));

  if (!validateHeader(header)) {
    lastError = "Invalid CVD header";
    return false;
  }

  m_version = header.version;
  m_sigCount = header.sigCount;

  qDebug() << "CVD Version:" << m_version << "Signatures:" << m_sigCount;

  // Try sigtool first (handles edge cases better)
  QDir dir;
  dir.mkpath(outputDir);
  if (extractWithSigtool(cvdPath, outputDir))
    return true;

  // Fallback: manual tar.gz extraction
  file.seek(512);
  QByteArray tarGzData = file.readAll();
  file.close();

  if (tarGzData.isEmpty()) {
    lastError = "No TAR.GZ data in CVD file";
    return false;
  }

  return extractTarGz(tarGzData, outputDir);
}

bool CVDExtractor::validateHeader(const CVDHeader &header) {
  if (strncmp(header.magic, "ClamAV-VDB:", 11) != 0) {
    qWarning() << "Invalid magic number";
    return false;
  }
  return true;
}

bool CVDExtractor::extractTarGz(const QByteArray &data,
                                const QString &outputDir) {
  QDir dir;
  if (!dir.mkpath(outputDir)) {
    lastError = "Cannot create output directory: " + outputDir;
    return false;
  }

  QString tempFile = outputDir + "/temp.tar.gz";
  QFile file(tempFile);
  if (!file.open(QIODevice::WriteOnly)) {
    lastError = "Cannot create temporary file";
    return false;
  }
  file.write(data);
  file.close();

  QProcess process;
  process.setWorkingDirectory(outputDir);
  process.start("tar", QStringList() << "-xzf" << tempFile);
  if (!process.waitForFinished(30000)) {
    lastError = "TAR extraction timeout";
    QFile::remove(tempFile);
    return false;
  }

  if (process.exitCode() != 0) {
    lastError = "TAR extraction failed: " + process.readAllStandardError();
    QFile::remove(tempFile);
    return false;
  }

  QFile::remove(tempFile);
  qDebug() << "CVD extracted successfully to" << outputDir;
  return true;
}
