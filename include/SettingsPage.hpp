// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SETTINGSPAGE_HPP
#define SETTINGSPAGE_HPP

#include <QCheckBox>
#include <QGroupBox>
#include <QWidget>

namespace Ui {
class SettingsPage;
}

class UpdateManager;
class SignatureDatabase;

class SettingsPage : public QWidget {
  Q_OBJECT

public:
  explicit SettingsPage(SignatureDatabase &db, UpdateManager *updManager,
                        QWidget *parent = nullptr);
  ~SettingsPage();

  void reloadTheme();

signals:
  void updateRequested();
  void manualCheckRequested();

private:
  Ui::SettingsPage *ui;
  SignatureDatabase &signatureDb;
  UpdateManager *updateManager;
  QCheckBox *m_cloudEnabledCb = nullptr;
  QVector<QGroupBox *> m_groups;
};

#endif // SETTINGSPAGE_HPP
