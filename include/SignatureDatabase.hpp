// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SIGNATUREDATABASE_HPP
#define SIGNATUREDATABASE_HPP

#include "AhoCorasick.hpp"
#include <QByteArray>
#include <QDateTime>
#include <QFuture>
#include <QMap>
#include <QReadWriteLock>
#include <QSet>
#include <QString>
#include <QTextStream>

struct SignatureCounts {
  int total = 0;
  int windows = 0;
  int linuxSig = 0;
  int macosSig = 0;
  int generic = 0;
};

struct SignatureDatabaseData {
  QMap<QString, QString> hashDb;
  AhoCorasick automaton;
  QSet<QByteArray> seenPatterns;
  uint32_t cvdVersion = 0;
  uint32_t cvdSigCount = 0;
  QDateTime lastLoadTime;
  int winCount = 0;
  int linuxCount = 0;
  int macosCount = 0;
};

class SignatureDatabase {
public:
  static SignatureDatabase &instance();
  SignatureDatabase();
  void clear();

  int loadFromDir(const QString &dirPath);
  QFuture<int> loadFromDirAsync(const QString &dirPath);

  QString checkHash(const QString &fileHash) const;
  QString checkContent(const QByteArray &fileContent) const;

  int signatureCount() const;
  SignatureCounts getCounts() const;
  uint32_t cvdVersion() const;
  uint32_t cvdSigCount() const;
  QDateTime lastLoadTime() const;

private:
  bool loadFileInto(SignatureDatabaseData &data, const QString &path);
  bool loadStreamInto(SignatureDatabaseData &data, QTextStream &in, const QString &sourceFile = QString());
  int loadInto(SignatureDatabaseData &data, const QString &dirPath);
  void swapData(SignatureDatabaseData &&newData);
  void clearData(SignatureDatabaseData &data);

  SignatureDatabaseData m_data;
  mutable QReadWriteLock m_lock;
};

#endif // SIGNATUREDATABASE_HPP
