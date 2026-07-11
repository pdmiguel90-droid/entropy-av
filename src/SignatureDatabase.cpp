// SPDX-License-Identifier: GPL-3.0-or-later

#include "SignatureDatabase.hpp"
#include "CVDExtractor.hpp"
#include <QCoreApplication>
#include <QReadWriteLock>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QtConcurrent>
#include <QProcess>
#include <QStandardPaths>
#include <QStringList>
#include <QTextStream>

static SignatureDatabase *s_instance = nullptr;

SignatureDatabase &SignatureDatabase::instance() {
  if (!s_instance) {
    s_instance = new SignatureDatabase();
  }
  return *s_instance;
}

SignatureDatabase::SignatureDatabase() {}

void SignatureDatabase::clearData(SignatureDatabaseData &data) {
  data.hashDb.clear();
  data.automaton.clear();
  data.seenPatterns.clear();
  data.cvdVersion = 0;
  data.cvdSigCount = 0;
  data.winCount = 0;
  data.linuxCount = 0;
  data.macosCount = 0;
}

void SignatureDatabase::clear() {
  QWriteLocker locker(&m_lock);
  clearData(m_data);
}

bool SignatureDatabase::loadFileInto(SignatureDatabaseData &data,
                                      const QString &path) {
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) {
    qWarning() << "Could not open database file for reading:" << path;
    return false;
  }

  QByteArray header = file.peek(12);
  if (header.startsWith("ClamAV-VDB")) {
    qInfo() << "Binary database file detected (CVD/CLD):" << path;
    file.close();

    QString tmpDir = QStandardPaths::writableLocation(
                         QStandardPaths::TempLocation) +
                     "/entropy-av_cvd_" +
                     QString::number(QCoreApplication::applicationPid());
    QDir().mkpath(tmpDir);

    CVDExtractor extractor;
    if (extractor.extractCVD(path, tmpDir)) {
      data.cvdVersion = extractor.version();
      data.cvdSigCount = extractor.sigCount();

      QDir tmp(tmpDir);
      QStringList filters;
      filters << "*.ndb" << "*.hdb" << "*.ldb";
      QStringList files = tmp.entryList(filters, QDir::Files);
      for (const QString &fn : files) {
        loadFileInto(data, tmp.absoluteFilePath(fn));
      }

      QDir(tmpDir).removeRecursively();
      return true;
    } else {
      qWarning() << "CVD unpacking failed for" << path
                 << ":" << extractor.getLastError();
    }

    if (file.open(QIODevice::ReadOnly)) {
      file.seek(512);
      QTextStream in(&file);
      return loadStreamInto(data, in, path);
    }
    return false;
  }

  QTextStream in(&file);
  return loadStreamInto(data, in, path);
}

bool SignatureDatabase::loadStreamInto(SignatureDatabaseData &data,
                                        QTextStream &in,
                                        const QString &sourceFile) {
  int loaded = 0;

  // Derive OS hints from the source filename once
  QString srcLower = QFileInfo(sourceFile).fileName().toLower();
  bool srcHintsWin = srcLower.contains("win");
  bool srcHintsLinux = srcLower.contains("linux") || srcLower.contains("unix");
  bool srcHintsMac = srcLower.contains("macos") || srcLower.contains("osx");

  auto tagByOS = [&](const QString &name) {
    QString nLower = name.toLower();
    if (srcHintsWin || nLower.startsWith("win.")) {
      data.winCount++;
    } else if (srcHintsLinux || nLower.startsWith("linux.") || nLower.startsWith("unix.")) {
      data.linuxCount++;
    } else if (srcHintsMac || nLower.startsWith("macos.") || nLower.startsWith("osx.")) {
      data.macosCount++;
    }
  };

  while (!in.atEnd()) {
    QString line = in.readLine().trimmed();
    if (line.isEmpty() || line.startsWith("#"))
      continue;

    QStringList parts = line.split(':');

    // .hdb format: Hash:Size:Name
    if (parts.size() >= 3 &&
        (parts[0].length() == 32 || parts[0].length() == 40 ||
         parts[0].length() == 64)) {
      QString hash = parts[0];
      QString name = parts[parts.size() - 1];
      if (parts.size() == 3)
        name = parts[2];

      QString cleanName;
      for (QChar c : name)
        if (c.isPrint())
          cleanName.append(c);

      if (!cleanName.isEmpty()) {
        data.hashDb.insert(hash, cleanName);
        tagByOS(cleanName);
        loaded++;
      }
      continue;
    }

    // .ndb format: Name:ContainerType:Offset:HexSignature
    if (parts.size() >= 4) {
      bool ndbOk = false;
      int containerType = parts[1].toInt(&ndbOk);
      if (ndbOk && containerType >= 0) {
        QString name = parts[0];
        QString hexSig = parts[3];

        QString cleanName;
        for (QChar c : name)
          if (c.isPrint())
            cleanName.append(c);

        QByteArray pattern = QByteArray::fromHex(hexSig.toLatin1());
        if (!pattern.isEmpty() && !cleanName.isEmpty()) {
          if (!data.seenPatterns.contains(pattern)) {
            data.seenPatterns.insert(pattern);
            data.automaton.addPattern(cleanName, pattern);
            loaded++;
            if (containerType == 1)      data.winCount++;
            else if (containerType == 6) data.linuxCount++;
            else if (containerType == 9) data.macosCount++;
          }
        }
        continue;
      }
    }

    // .ldb format: Name:LogicExpression:Offset1:Sig1:Offset2:Sig2:...
    if (parts.size() >= 4 && parts[1].contains('&')) {
      QString name = parts[0];
      QString logic = parts[1];
      QVector<QByteArray> ldbPatterns;
      for (int i = 2; i + 1 < parts.size(); i += 2) {
        QByteArray pat = QByteArray::fromHex(parts[i + 1].toLatin1());
        if (!pat.isEmpty())
          ldbPatterns.append(pat);
      }
      if (ldbPatterns.size() >= 1) {
        QString cleanName;
        for (QChar c : name)
          if (c.isPrint())
            cleanName.append(c);
        data.automaton.addLdbSignature(cleanName, logic, ldbPatterns);
        tagByOS(cleanName);
        loaded++;
      }
    }
  }

  return loaded > 0;
}

int SignatureDatabase::loadInto(SignatureDatabaseData &data,
                                 const QString &dirPath) {
  QDir dir(dirPath);
  if (!dir.exists()) {
    qWarning() << "Database directory does not exist:" << dirPath;
    return 0;
  }

  QProcess::execute("sh", QStringList()
                              << "-c"
                              << QString("find %1 -type f -exec chmod 644 {} +")
                                     .arg(dir.absolutePath()));
  QProcess::execute(
      "sh",
      QStringList() << "-c" << QString("chmod 755 %1").arg(dir.absolutePath()));

  QStringList filters;
  filters << "*.cvd" << "*.cld" << "*.ndb" << "*.hdb" << "*.ldb";
  QStringList files = dir.entryList(filters, QDir::Files);

  for (const QString &fn : files) {
    loadFileInto(data, dir.absoluteFilePath(fn));
  }

  data.automaton.build();
  data.lastLoadTime = QDateTime::currentDateTime();

  int total = data.hashDb.size() + data.automaton.patternCount();
  return total;
}

int SignatureDatabase::loadFromDir(const QString &dirPath) {
  SignatureDatabaseData newData;
  int total = loadInto(newData, dirPath);
  {
    QWriteLocker locker(&m_lock);
    m_data = std::move(newData);
  }
  return total;
}

QFuture<int> SignatureDatabase::loadFromDirAsync(const QString &dirPath) {
  return QtConcurrent::run([this, dirPath]() {
    SignatureDatabaseData newData;
    int total = loadInto(newData, dirPath);
    QMetaObject::invokeMethod(QCoreApplication::instance(),
        [this, newData = std::move(newData)]() mutable {
          swapData(std::move(newData));
        }, Qt::QueuedConnection);
    return total;
  });
}

void SignatureDatabase::swapData(SignatureDatabaseData &&newData) {
  QWriteLocker locker(&m_lock);
  m_data = std::move(newData);
}

QString SignatureDatabase::checkHash(const QString &fileHash) const {
  QReadLocker locker(&m_lock);
  auto it = m_data.hashDb.find(fileHash);
  if (it != m_data.hashDb.end())
    return it.value();
  return QString();
}

QString SignatureDatabase::checkContent(const QByteArray &fileContent) const {
  QReadLocker locker(&m_lock);
  QStringList matches = m_data.automaton.search(fileContent);
  if (!matches.isEmpty())
    return matches.first();

  QStringList ldbMatches = m_data.automaton.evaluateLdb(fileContent);
  if (!ldbMatches.isEmpty())
    return ldbMatches.first();

  return QString();
}

uint32_t SignatureDatabase::cvdVersion() const {
  QReadLocker locker(&m_lock);
  return m_data.cvdVersion;
}

uint32_t SignatureDatabase::cvdSigCount() const {
  QReadLocker locker(&m_lock);
  return m_data.cvdSigCount;
}

QDateTime SignatureDatabase::lastLoadTime() const {
  QReadLocker locker(&m_lock);
  return m_data.lastLoadTime;
}

int SignatureDatabase::signatureCount() const {
  QReadLocker locker(&m_lock);
  return m_data.hashDb.size() + m_data.automaton.patternCount();
}

SignatureCounts SignatureDatabase::getCounts() const {
  QReadLocker locker(&m_lock);
  SignatureCounts c;
  int otherNdb = m_data.automaton.patternCount() -
                 m_data.winCount - m_data.linuxCount - m_data.macosCount;
  if (otherNdb < 0) otherNdb = 0;
  c.windows   = m_data.winCount;
  c.linuxSig  = m_data.linuxCount;
  c.macosSig  = m_data.macosCount;
  c.generic   = otherNdb + m_data.hashDb.size();
  c.total     = c.windows + c.linuxSig + c.macosSig + c.generic;
  return c;
}
