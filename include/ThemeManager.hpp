// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef THEMEMANAGER_HPP
#define THEMEMANAGER_HPP

#include <QMap>
#include <QObject>
#include <QString>
#include <QStringList>

class ThemeManager : public QObject {
  Q_OBJECT
public:
  static ThemeManager &instance();

  void applyTheme();
  void applyTheme(const QString &themeName);
  QStringList availableThemes() const;
  QString getCurrentTheme() const;

  QString color(const QString &key) const;

signals:
  void themeChanged(const QString &themeName);

private:
  ThemeManager();
  ~ThemeManager() = default;
  ThemeManager(const ThemeManager &) = delete;
  ThemeManager &operator=(const ThemeManager &) = delete;

  void initializePalettes();
  QString buildStylesheet() const;
  QString detectSystemTheme() const;

  QMap<QString, QMap<QString, QString>> palettes;
  QString currentTheme;
};

#endif // THEMEMANAGER_HPP
