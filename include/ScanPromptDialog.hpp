// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SCANPROMPTDIALOG_HPP
#define SCANPROMPTDIALOG_HPP

#include <QDialog>

class ScanPromptDialog : public QDialog {
  Q_OBJECT

public:
  enum ScanType { None, Quick, Full };

  explicit ScanPromptDialog(const QString &deviceName,
                            QWidget *parent = nullptr);
  ScanType getSelectedScanType() const;

private:
  ScanType selectedType;
  void setupUi(const QString &deviceName);
};

#endif // SCANPROMPTDIALOG_HPP
