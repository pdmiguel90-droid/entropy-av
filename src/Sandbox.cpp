// SPDX-License-Identifier: GPL-3.0-or-later

#include "Sandbox.hpp"
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QDebug>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTimer>
#include <QCoreApplication>
#include <QtConcurrent/QtConcurrentRun>

Sandbox::Sandbox(QObject *parent) : QObject(parent) {}

void Sandbox::analyze(const QString &filePath, int timeoutSecs) {
  auto *watcher = new QFutureWatcher<SandboxReport>(this);
  connect(watcher, &QFutureWatcher<SandboxReport>::finished, this,
          [this, watcher]() {
    SandboxReport r = watcher->result();
    if (r.hasError())
      emit analysisError(r.filePath, r.errorMessage);
    else
      emit analysisComplete(r);
    watcher->deleteLater();
  });
  watcher->setFuture(QtConcurrent::run([this, filePath, timeoutSecs]() {
    return analyzeImpl(filePath, timeoutSecs);
  }));
}

SandboxReport Sandbox::analyzeSync(const QString &filePath, int timeoutSecs) {
  return analyzeImpl(filePath, timeoutSecs);
}

SandboxReport Sandbox::analyzeImpl(const QString &filePath, int timeoutSecs) {
  QFileInfo fi(filePath);
  if (!fi.exists() || !fi.isFile()) {
    SandboxReport r;
    r.errorMessage = tr("File not found: %1").arg(filePath);
    return r;
  }

  // Verify required tools
  if (!checkToolAvailable("bwrap")) {
    SandboxReport r;
    r.errorMessage = tr("Sandbox requires bubblewrap (bwrap). Install it with:\n"
                        "  sudo apt install bubblewrap    # Debian/Ubuntu\n"
                        "  sudo dnf install bubblewrap    # Fedora\n"
                        "  sudo pacman -S bubblewrap      # Arch");
    return r;
  }
  if (!checkToolAvailable("strace")) {
    SandboxReport r;
    r.errorMessage = tr("Sandbox requires strace. Install it with:\n"
                        "  sudo apt install strace        # Debian/Ubuntu\n"
                        "  sudo dnf install strace        # Fedora\n"
                        "  sudo pacman -S strace          # Arch");
    return r;
  }

  QTemporaryDir tempDir;
  if (!tempDir.isValid()) {
    SandboxReport r;
    r.errorMessage = tr("Failed to create temporary directory for sandbox");
    return r;
  }
  QString tempPath = tempDir.path();

  QString sandboxedPath = tempPath + "/" + fi.fileName();
  if (!QFile::copy(filePath, sandboxedPath)) {
    return SandboxReport();
  }
  QFile::setPermissions(sandboxedPath,
    QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner |
    QFile::ReadUser | QFile::ExeUser);

  QStringList bwrapArgs = {
    "--ro-bind", "/usr", "/usr",
    "--ro-bind", "/lib", "/lib",
    "--ro-bind", "/lib64", "/lib64",
    "--ro-bind", "/etc", "/etc",
    "--tmpfs", "/tmp",
    "--tmpfs", "/home",
    "--tmpfs", "/var",
    "--tmpfs", "/run",
    "--unshare-net",
    "--unshare-ipc",
    "--unshare-pid",
    "--proc", "/proc",
    "--dev", "/dev",
    "--die-with-parent",
    "--ro-bind", tempPath, tempPath,
    "--chdir", tempPath,
    "./" + fi.fileName()
  };

  QStringList straceArgs = {
    "-f", "-e", "trace=open,openat,read,write,connect,sendto,execve,fork,clone,kill,signal",
    "-o", tempPath + "/strace.log",
    "bwrap"
  };
  straceArgs << bwrapArgs;

  QString output = runStrace("strace", straceArgs, timeoutSecs);

  // Clean up copied file (QTemporaryDir handles the rest)
  QFile::remove(sandboxedPath);

  SandboxReport report = parseStraceOutput(
    tempPath + "/strace.log", filePath);

  // Parse also the output for any printed messages
  if (!output.isEmpty()) {
    report.filesAccessed.append("stdout: " + output.left(200));
  }

  return report;
}

QString Sandbox::runStrace(const QString &cmd, const QStringList &args, int timeout) {
  QProcess proc;
  proc.setProcessChannelMode(QProcess::MergedChannels);
  proc.start(cmd, args);
  if (!proc.waitForStarted(5000)) {
    return QString();
  }

  QTimer timer;
  timer.setSingleShot(true);
  QObject::connect(&timer, &QTimer::timeout, [&]() {
    if (proc.state() != QProcess::NotRunning) {
      proc.kill();
    }
  });
  timer.start(timeout * 1000);

  proc.waitForFinished(timeout * 1000 + 2000);
  timer.stop();

  if (proc.state() != QProcess::NotRunning) {
    proc.kill();
    proc.waitForFinished(2000);
  }

  return proc.readAll();
}

bool Sandbox::checkToolAvailable(const QString &name) {
  QProcess proc;
  proc.start("which", {name});
  proc.waitForFinished(3000);
  return proc.exitCode() == 0;
}

SandboxReport Sandbox::parseStraceOutput(const QString &logPath, const QString &filePath) {
  SandboxReport report;
  report.filePath = filePath;
  report.fileName = QFileInfo(filePath).fileName();
  report.timestamp = QDateTime::currentDateTime();

  QFile f(logPath);
  if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
    return report;
  }

  QSet<QString> files;
  QSet<QString> nets;
  QSet<QString> procs;
  QSet<QString> sigs;
  QSet<QString> writes;
  QRegularExpression openRe(R"(open(at)?\("[^"]+")");
  QRegularExpression connectRe(R"(connect\([^)]+\))");
  QRegularExpression execRe(R"(execve\("[^"]+")");
  QRegularExpression killRe(R"re(kill\([^)]+\))re");
  QRegularExpression writeRe(R"re(write\([^)]+\))re");

  while (!f.atEnd()) {
    QString line = f.readLine(4096);
    report.straceLog += line;

    if (openRe.match(line).hasMatch()) {
      int start = line.indexOf('"');
      int end = line.indexOf('"', start + 1);
      if (start >= 0 && end > start)
        files.insert(line.mid(start + 1, end - start - 1));
    }
    if (connectRe.match(line).hasMatch()) {
      nets.insert(line.trimmed().left(120));
    }
    if (execRe.match(line).hasMatch()) {
      int start = line.indexOf('"');
      int end = line.indexOf('"', start + 1);
      if (start >= 0 && end > start)
        procs.insert(line.mid(start + 1, end - start - 1));
    }
    if (killRe.match(line).hasMatch()) {
      sigs.insert(line.trimmed().left(120));
    }
    if (writeRe.match(line).hasMatch()) {
      writes.insert(line.trimmed().left(120));
    }
  }

  report.filesAccessed = files.values();
  report.networkAttempts = nets.values();
  report.processesSpawned = procs.values();
  report.signalsReceived = sigs.values();
  report.fileWritten = writes.values();

  f.close();
  return report;
}

QString SandboxReport::summary() const {
  if (hasError()) return errorMessage;
  QString s;
  s += QString("File: %1\n").arg(fileName);
  s += QString("Time: %1\n").arg(timestamp.toString("yyyy-MM-dd HH:mm:ss"));
  s += QString("Exit code: %1\n").arg(exitCode);
  if (timedOut)
    s += "Status: TIMED OUT (no malicious behavior detected within limit)\n";
  else
    s += QString("Status: Exited with code %1\n").arg(exitCode);
  s += QString("Files accessed: %1\n").arg(filesAccessed.size());
  s += QString("Network attempts: %1\n").arg(networkAttempts.size());
  s += QString("Processes spawned: %1\n").arg(processesSpawned.size());
  s += QString("Signals sent/received: %1\n").arg(signalsReceived.size());
  s += QString("Write operations: %1\n").arg(fileWritten.size());

  if (!networkAttempts.isEmpty()) {
    s += "\nNetwork activity detected!";
  }
  if (processesSpawned.size() > 2) {
    s += "\nMultiple process spawns detected!";
  }

  return s;
}
