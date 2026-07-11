// SPDX-License-Identifier: GPL-3.0-or-later

#include "WhitelistManager.hpp"
#include <QDir>
#include <QFileInfo>
#include <QSettings>
#include <QStandardPaths>

WhitelistManager &WhitelistManager::instance() {
  static WhitelistManager instance;
  return instance;
}

WhitelistManager::WhitelistManager(QObject *parent) : QObject(parent) {
  load();
}

void WhitelistManager::addPath(const QString &path) {
  QString cleanPath = QDir::cleanPath(path);
  if (!cleanPath.isEmpty()) {
    whitelistedPaths.insert(cleanPath);
    save();
  }
}

void WhitelistManager::removePath(const QString &path) {
  if (whitelistedPaths.remove(QDir::cleanPath(path))) {
    save();
  }
}

bool WhitelistManager::isWhitelisted(const QString &path) const {
  QString cleanPath = QDir::cleanPath(path);

  // Check exact match or if it's inside a whitelisted directory
  for (const QString &wp : whitelistedPaths) {
    if (cleanPath == wp || cleanPath.startsWith(wp + "/")) {
      return true;
    }
  }
  return false;
}

QStringList WhitelistManager::getWhitelistedPaths() const {
  return whitelistedPaths.values();
}

void WhitelistManager::load() {
  QSettings settings("Entropy-AV", "Whitelist");
  QStringList list = settings.value("paths").toStringList();
  whitelistedPaths = QSet<QString>(list.begin(), list.end());
}

void WhitelistManager::save() {
  QSettings settings("Entropy-AV", "Whitelist");
  settings.setValue(
      "paths", QStringList(whitelistedPaths.begin(), whitelistedPaths.end()));
}
