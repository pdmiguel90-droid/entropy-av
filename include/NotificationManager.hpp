// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef NOTIFICATIONMANAGER_HPP
#define NOTIFICATIONMANAGER_HPP

#include <QDialog>
#include <QLabel>
#include <QPushButton>

class NotificationManager : public QDialog {
  Q_OBJECT
public:
  enum Action {
    Ignore,
    Whitelist,
    Terminate
  };

  explicit NotificationManager(const QString &processPath, const QString &threatName, int pid, QWidget *parent = nullptr);
  ~NotificationManager() = default;

  Action getAction() const { return m_action; }

private slots:
  void onWhitelistClicked();
  void onTerminateClicked();
  void onIgnoreClicked();

private:
  Action m_action = Ignore;
  QString m_path;
  int m_pid;
};

#endif // NOTIFICATIONMANAGER_HPP
