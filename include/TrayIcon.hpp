// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef TRAYICON_HPP
#define TRAYICON_HPP

#include <QAction>
#include <QMainWindow>
#include <QMenu>
#include <QObject>
#include <QSystemTrayIcon>

class TrayIcon : public QObject {
  Q_OBJECT
public:
  enum Status { Safe, Normal = Safe, Warning, Danger };

  explicit TrayIcon(QMainWindow *mw, QObject *parent = nullptr);
  void setStatus(Status status);
  void showMessage(const QString &title, const QString &message,
                   QSystemTrayIcon::MessageIcon icon = QSystemTrayIcon::Information);
  void setToolTip(const QString &tip);

signals:
  void updateOnlineRequested();
  void updateLocalRequested();

public slots:
  void showWindow();

private:
  void createIcons();
  void createActions();
  QSystemTrayIcon *trayIcon = nullptr;
  QMenu *trayMenu = nullptr;
  QMainWindow *mainWindow = nullptr;
  QIcon iconSafe;
  QIcon iconWarning;
  QIcon iconDanger;
};

#endif // TRAYICON_HPP
