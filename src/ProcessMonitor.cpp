// SPDX-License-Identifier: GPL-3.0-or-later

#include "ProcessMonitor.hpp"
#include <QDebug>
#include <QDir>
#include <QFileInfo>
#include <signal.h>
#include <unistd.h>

ProcessMonitor::ProcessMonitor(QObject *parent)
    : QObject(parent), m_running(false) {
  m_timer = new QTimer(this);
  connect(m_timer, &QTimer::timeout, this, &ProcessMonitor::scanProcesses);
}

ProcessMonitor::~ProcessMonitor() { stop(); }

bool ProcessMonitor::start() {
  if (m_running)
    return true;

  // Defer initial scan to avoid blocking startup
  // Only scan user processes in specific directories to reduce overhead
  m_running = true;

  // Start timer first for responsiveness
  m_timer->start(10000); // Check every 10 seconds

  // Defer initial baseline scan by 2 seconds
  QTimer::singleShot(2000, this, [this]() {
    if (m_running) {
      updateProcessList();
    }
  });

  qInfo()
      << "Process Monitor started (Polling mode, 10s interval, deferred init).";
  return true;
}

void ProcessMonitor::stop() {
  if (!m_running)
    return;
  m_timer->stop();
  m_running = false;
  qInfo() << "Process Monitor stopped.";
}

QString ProcessMonitor::getExecutablePath(int pid) {
  QString exePath = QString("/proc/%1/exe").arg(pid);
  QFileInfo info(exePath);
  if (info.exists() && info.isSymLink()) {
    return info.symLinkTarget();
  }
  return QString();
}

bool ProcessMonitor::terminateProcess(int pid) {
  if (pid <= 1)
    return false; // Safety check
  // Try graceful termination first
  if (kill(pid, SIGTERM) == 0) {
    usleep(500000); // 500ms grace period
  }
  return kill(pid, SIGKILL) == 0;
}

void ProcessMonitor::scanProcesses() { updateProcessList(); }

void ProcessMonitor::updateProcessList() {
  QDir procDir("/proc");
  QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);

  QSet<int> currentPids;
  currentPids.reserve(entries.size());

  for (const QString &name : entries) {
    bool ok;
    int pid = name.toInt(&ok);
    if (ok) {
      currentPids.insert(pid);
    }
  }

  // First run: just establish baseline, do NOT emit processStarted
  if (!m_initialBaselineCollected) {
    m_activePids = currentPids;
    m_initialBaselineCollected = true;
    qInfo() << "ProcessMonitor: initial baseline collected,"
            << m_activePids.size() << "processes tracked.";
    return;
  }

  // Detect new processes
  QSet<int> newPids = currentPids - m_activePids;
  for (int pid : newPids) {
    QString path = getExecutablePath(pid);
    if (!path.isEmpty()) {
      // Skip build directory and development paths to avoid false positives
      if (path.contains("/build/") ||
          path.contains("/.local/share/Entropy-AV")) {
        continue;
      }

      // Only scan user processes (in /home, /tmp, /media, /usr/local, /opt,
      // /root)
      if (path.startsWith("/home/") || path.startsWith("/tmp/") ||
          path.startsWith("/media/") || path.startsWith("/usr/local/") ||
          path.startsWith("/opt/") || path.startsWith("/root/")) {
        m_pidToPath[pid] = path;
        emit processStarted(pid, path);
      }
    }
  }

  // Detect finished processes
  QSet<int> removedPids = m_activePids - currentPids;
  for (int pid : removedPids) {
    m_pidToPath.remove(pid);
    emit processFinished(pid);
  }

  m_activePids = currentPids;
}
