// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef QUARANTINEMANAGER_HPP
#define QUARANTINEMANAGER_HPP

#include <QObject>
#include <QString>

class QuarantineManager : public QObject {
  Q_OBJECT
public:
  explicit QuarantineManager(QObject *parent = nullptr);

  // Returns true if successful
  bool quarantineFile(const QString &filePath, const QString &virusName);

  QString getLastError() const { return lastError; }

private:
  QString quarantineDir;
  QString lastError;

  void ensureQuarantineDirExists();
  void cleanupOldFiles();
};

#endif // QUARANTINEMANAGER_HPP
