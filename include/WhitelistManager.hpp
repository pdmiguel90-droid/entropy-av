// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WHITELISTMANAGER_HPP
#define WHITELISTMANAGER_HPP

#include <QObject>
#include <QSet>
#include <QStringList>

class WhitelistManager : public QObject {
  Q_OBJECT
public:
  static WhitelistManager &instance();

  void addPath(const QString &path);
  void removePath(const QString &path);
  bool isWhitelisted(const QString &path) const;
  QStringList getWhitelistedPaths() const;

  void load();
  void save();

private:
  WhitelistManager(QObject *parent = nullptr);
  QSet<QString> whitelistedPaths;
};

#endif // WHITELISTMANAGER_HPP
