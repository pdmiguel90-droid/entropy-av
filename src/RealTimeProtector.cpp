// SPDX-License-Identifier: GPL-3.0-or-later

#include "RealTimeProtector.hpp"
#include "CloudSignatureManager.hpp"
#include "QuarantineManager.hpp"
#include "Scanner.hpp"
#include "SettingsManager.hpp"
#include "WhitelistManager.hpp"

#include <QCryptographicHash>
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QPair>
#include <QtConcurrent/QtConcurrentRun>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/fanotify.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

RealTimeProtector::RealTimeProtector(Scanner &scanner, QObject *parent)
    : QObject(parent), m_scanner(scanner) {}

RealTimeProtector::~RealTimeProtector() {
  stop();
}

bool RealTimeProtector::start() {
  if (m_running) {
    qDebug() << "RealTimeProtector already running";
    return true;
  }

  // Try fanotify with permission events (CAP_SYS_ADMIN required)
  m_fanotifyFd = fanotify_init(FAN_CLASS_CONTENT,
                                O_RDONLY | O_CLOEXEC | O_LARGEFILE);
  m_usePermEvents = true;
  if (m_fanotifyFd < 0 && errno == EPERM) {
    // Fallback: notification only (no blocking, read-only scan)
    qDebug() << "No CAP_SYS_ADMIN, trying notification-only fanotify";
    m_fanotifyFd = fanotify_init(FAN_CLASS_NOTIF,
                                  O_RDONLY | O_CLOEXEC | O_LARGEFILE);
    m_usePermEvents = false;
  }

  if (m_fanotifyFd < 0) {
    qWarning() << "fanotify not available:" << strerror(errno)
               << "- protection disabled";
    if (errno == EPERM) {
      qInfo() << "To enable file blocking without sudo, run:"
              << "sudo setcap cap_sys_admin=+ep" << QCoreApplication::applicationFilePath();
    }
    return false;
  }

  // Mark the entire mount namespace for open events
  // FAN_CLASS_CONTENT: use FAN_OPEN_PERM (can deny access)
  // FAN_CLASS_NOTIF: use FAN_OPEN (notification only)
  unsigned long mask = m_usePermEvents
      ? (FAN_OPEN_PERM | FAN_EVENT_ON_CHILD)
      : (FAN_OPEN | FAN_EVENT_ON_CHILD);
  if (fanotify_mark(m_fanotifyFd, FAN_MARK_ADD | FAN_MARK_MOUNT,
                    mask, AT_FDCWD, "/") < 0) {
    qWarning() << "fanotify_mark failed:" << strerror(errno);
    close(m_fanotifyFd);
    m_fanotifyFd = -1;
    return false;
  }

  m_notifier = new QSocketNotifier(m_fanotifyFd, QSocketNotifier::Read, this);
  connect(m_notifier, &QSocketNotifier::activated, this,
          &RealTimeProtector::handleFanotifyEvents);

  m_running = true;
  emit protectionStarted();
  qDebug() << "Real-time protection started with fanotify";
  return true;
}

void RealTimeProtector::stop() {
  if (!m_running)
    return;
  m_running = false;

  // Close fd first to prevent new events, then delete notifier
  if (m_fanotifyFd >= 0) {
    close(m_fanotifyFd);
    m_fanotifyFd = -1;
  }
  if (m_notifier) {
    delete m_notifier;
    m_notifier = nullptr;
  }

  m_scanCache.clear();
  emit protectionStopped();
  qDebug() << "Real-time protection stopped";
}

bool RealTimeProtector::addWatchPath(const QString &path, bool) {
  // fanotify covers the entire filesystem via the mount mark in start().
  // addWatchPath is a no-op for fanotify. Accept and return true for
  // API compatibility with the old inotify interface.
  Q_UNUSED(path)
  return m_running;
}

void RealTimeProtector::removeWatchPath(const QString &) {
  // No-op; fanotify mark covers everything.
}

QString RealTimeProtector::getPathFromFd(int fd) {
  char buf[PATH_MAX];
  QString link = QString("/proc/self/fd/%1").arg(fd);
  ssize_t len = readlink(qPrintable(link), buf, sizeof(buf) - 1);
  if (len < 0)
    return {};
  buf[len] = '\0';
  return QString::fromUtf8(buf);
}

void RealTimeProtector::respond(int eventFd, bool allow) {
  struct fanotify_response resp;
  resp.fd = eventFd;
  resp.response = allow ? FAN_ALLOW : FAN_DENY;
  write(m_fanotifyFd, &resp, sizeof(resp));
  close(eventFd);
}

bool RealTimeProtector::shouldSkip(const QString &filePath) {
  QFileInfo info(filePath);

  // Must exist
  if (!info.exists() || !info.isFile())
    return true;

  // Check cache
  auto it = m_scanCache.find(filePath);
  if (it != m_scanCache.end() && !it->isExpired()) {
    if (it->isThreat) {
      // Still deny while cached
      return false;
    }
    return true; // known clean, skip
  }

  // Whitelist
  if (WhitelistManager::instance().isWhitelisted(filePath))
    return true;

  // Size limit
  int maxSizeMB = SettingsManager::instance().getMaxFileSizeMB();
  qint64 maxSize = maxSizeMB * 1024LL * 1024LL;
  if (info.size() > maxSize)
    return true;

  return false;
}

QString RealTimeProtector::quickHash(const QString &filePath) {
  QFile file(filePath);
  if (!file.open(QIODevice::ReadOnly))
    return {};

  QCryptographicHash hash(QCryptographicHash::Sha256);
  // Read first 64KB for speed
  QByteArray chunk = file.read(65536);
  if (chunk.isEmpty()) {
    file.close();
    return {};
  }
  hash.addData(chunk);
  file.close();
  return QString(hash.result().toHex());
}

void RealTimeProtector::handleFanotifyEvents() {
  // Process multiple events in one read
  alignas(struct fanotify_event_metadata) char buffer[4096];
  ssize_t len = read(m_fanotifyFd, buffer, sizeof(buffer));
  if (len <= 0) {
    if (errno != EAGAIN)
      qWarning() << "fanotify read error:" << strerror(errno);
    return;
  }

  struct fanotify_event_metadata *meta =
      (struct fanotify_event_metadata *)buffer;

  while (FAN_EVENT_OK(meta, len)) {
    bool isPermEvent = !!(meta->mask & FAN_OPEN_PERM);
    bool isOpenEvent = !!(meta->mask & FAN_OPEN);

    if (isPermEvent || isOpenEvent) {
      emit fileAccessDetected(QString("pid=%1").arg(meta->pid));

      QString filePath = getPathFromFd(meta->fd);

      if (!filePath.isEmpty() && !shouldSkip(filePath)) {
        if (m_scanCache.contains(filePath)) {
          auto &entry = m_scanCache[filePath];
          if (!entry.isExpired()) {
            if (entry.isThreat) {
              if (isPermEvent)
                respond(meta->fd, false);
              m_threatsBlocked++;
              emit threatBlocked(filePath, entry.threatName);
              emit statisticsUpdated(m_filesScanned, m_threatsBlocked);
              close(meta->fd);
              meta = FAN_EVENT_NEXT(meta, len);
              continue;
            }
            if (isPermEvent)
              respond(meta->fd, true);
            close(meta->fd);
            meta = FAN_EVENT_NEXT(meta, len);
            continue;
          }
        }

        // Not cached — quick hash + cloud DB check
        QString hash = quickHash(filePath);
        if (!hash.isEmpty()) {
          if (CloudSignatureManager::instance().isMalicious(hash)) {
            QString name = CloudSignatureManager::instance().getThreatName(hash);
            FanCacheEntry ce;
            ce.hash = hash;
            ce.timestamp = QDateTime::currentDateTime();
            ce.isThreat = true;
            ce.threatName = name;
            m_scanCache[filePath] = ce;
            if (isPermEvent)
              respond(meta->fd, false);
            m_threatsBlocked++;
            emit threatBlocked(filePath, name);
            emit statisticsUpdated(m_filesScanned, m_threatsBlocked);
            close(meta->fd);
            meta = FAN_EVENT_NEXT(meta, len);
            continue;
          }
        }

        // Unknown — allow, scan in background
        FanCacheEntry ce;
        ce.hash = hash;
        ce.timestamp = QDateTime::currentDateTime();
        ce.isThreat = false;
        m_scanCache[filePath] = ce;
        if (isPermEvent)
          respond(meta->fd, true);

        m_filesScanned++;
        emit scanningFile(filePath);
        emit statisticsUpdated(m_filesScanned, m_threatsBlocked);

        if (!hash.isEmpty())
          backgroundScan(filePath, hash);
      } else if (isPermEvent) {
        respond(meta->fd, true);
      }

      close(meta->fd);
    } else {
      close(meta->fd);
    }

    meta = FAN_EVENT_NEXT(meta, len);
  }

  cleanupCache();
}

void RealTimeProtector::backgroundScan(const QString &filePath,
                                        const QString &quickHash) {
  auto *watcher = new QFutureWatcher<QPair<bool, QString>>(this);
  connect(watcher, &QFutureWatcher<QPair<bool, QString>>::finished, this,
          [this, watcher, filePath]() {
    auto result = watcher->result();
    bool isThreat = result.first;
    QString threatName = result.second;
    if (isThreat) {
      // Update cache entry to threat
      auto it = m_scanCache.find(filePath);
      if (it != m_scanCache.end()) {
        it->isThreat = true;
        it->threatName = threatName;
      }
      m_threatsBlocked++;
      emit threatBlocked(filePath, threatName);
      emit statisticsUpdated(m_filesScanned, m_threatsBlocked);
      qWarning() << "Background scan confirmed threat:" << filePath << threatName;
    }
    watcher->deleteLater();
  });

  watcher->setFuture(QtConcurrent::run([this, filePath, quickHash]() -> QPair<bool, QString> {
    Q_UNUSED(this)
    // Full SHA256 (reads entire file, unlike quickHash which reads 64KB)
    QString fullHash = m_scanner.calculateFileHash(filePath);
    if (fullHash.isEmpty())
      return {false, QString()};

    if (CloudSignatureManager::instance().isMalicious(fullHash)) {
      QString name = CloudSignatureManager::instance().getThreatName(fullHash);
      return {true, name};
    }

    return {false, QString()};
  }));
}

void RealTimeProtector::cleanupCache() {
  QDateTime now = QDateTime::currentDateTime();
  QStringList expired;
  for (auto it = m_scanCache.begin(); it != m_scanCache.end(); ++it) {
    if (it->isExpired(600))
      expired.append(it.key());
  }
  for (const auto &key : expired)
    m_scanCache.remove(key);
}
