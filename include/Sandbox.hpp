// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SANDBOX_HPP
#define SANDBOX_HPP

#include <QObject>
#include <QString>
#include <QStringList>
#include <QDateTime>
#include <QFutureWatcher>

struct SandboxReport {
  QString filePath;
  QString fileName;
  QString errorMessage;
  QStringList filesAccessed;
  QStringList networkAttempts;
  QStringList processesSpawned;
  QStringList signalsReceived;
  QStringList fileWritten;
  QString straceLog;
  int exitCode = -1;
  bool timedOut = false;
  QDateTime timestamp;
  bool hasError() const { return !errorMessage.isEmpty(); }
  QString summary() const;
};

class Sandbox : public QObject {
  Q_OBJECT

public:
  explicit Sandbox(QObject *parent = nullptr);

  void analyze(const QString &filePath, int timeoutSecs = 30);
  SandboxReport analyzeSync(const QString &filePath, int timeoutSecs = 30);

signals:
  void analysisComplete(const SandboxReport &report);
  void analysisError(const QString &filePath, const QString &error);

private:
  QString runStrace(const QString &cmd, const QStringList &args, int timeout);
  SandboxReport parseStraceOutput(const QString &output, const QString &filePath);
  SandboxReport analyzeImpl(const QString &filePath, int timeoutSecs);
  bool checkToolAvailable(const QString &name);
};

#endif // SANDBOX_HPP
