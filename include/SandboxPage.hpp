// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SANDBOXPAGE_HPP
#define SANDBOXPAGE_HPP

#include <QWidget>
#include <QVector>
#include "Sandbox.hpp"

namespace Ui {
class SandboxPage;
}

class SandboxPage : public QWidget {
  Q_OBJECT

public:
  explicit SandboxPage(QWidget *parent = nullptr);
  ~SandboxPage();
  void addReport(const SandboxReport &report);

private:
  void populateTable();
  void onSelectionChanged();
  Ui::SandboxPage *ui;
  QVector<SandboxReport> m_reports;
};

#endif // SANDBOXPAGE_HPP
