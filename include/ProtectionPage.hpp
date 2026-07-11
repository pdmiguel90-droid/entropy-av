// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef PROTECTIONPAGE_HPP
#define PROTECTIONPAGE_HPP

#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QWidget>
#include <functional>
#include <QVector>

namespace Ui {
class ProtectionPage;
}

class ProtectionPage : public QWidget {
  Q_OBJECT

public:
  explicit ProtectionPage(QWidget *parent = nullptr);
  ~ProtectionPage();

  void createOptions();
  void reloadTheme();

private:
  Ui::ProtectionPage *ui;
  QWidget *createOption(QString name, QString desc, bool checked,
                        std::function<void(bool)> setter,
                        std::function<bool()> getter = nullptr);
  void refreshOptions();

  struct OptionBinding {
    QCheckBox *checkbox;
    std::function<bool()> getter;
  };
  QVector<OptionBinding> m_bindings;

  struct OptWidgets {
    QCheckBox *cb = nullptr;
    QLabel *desc = nullptr;
  };
  QVector<OptWidgets> m_optWidgets;
  QLabel *m_scanTypeLabel = nullptr;
  QComboBox *m_scanTypeCombo = nullptr;
};

#endif // PROTECTIONPAGE_HPP
