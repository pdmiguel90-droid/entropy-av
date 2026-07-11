// SPDX-License-Identifier: GPL-3.0-or-later

#include "ScanPromptDialog.hpp"
#include "ThemeManager.hpp"
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

ScanPromptDialog::ScanPromptDialog(const QString &deviceName, QWidget *parent)
    : QDialog(parent), selectedType(None) {
  setupUi(deviceName);
}

void ScanPromptDialog::setupUi(const QString &deviceName) {
  setWindowTitle(tr("USB Detected"));
  QVBoxLayout *layout = new QVBoxLayout(this);

  QLabel *label = new QLabel(
      tr("Device inserted: %1\nWhat type of scan would you like to perform?")
          .arg(deviceName),
      this);
  label->setAlignment(Qt::AlignCenter);
  layout->addWidget(label);

  QPushButton *quickScanBtn = new QPushButton(tr("Quick Scan"), this);
  quickScanBtn->setObjectName("successBtn");
  connect(quickScanBtn, &QPushButton::clicked, [this]() {
    selectedType = Quick;
    accept();
  });
  layout->addWidget(quickScanBtn);

  QPushButton *fullScanBtn = new QPushButton(tr("Full Scan"), this);
  connect(fullScanBtn, &QPushButton::clicked, [this]() {
    selectedType = Full;
    accept();
  });
  layout->addWidget(fullScanBtn);

  QPushButton *cancelBtn = new QPushButton(tr("Cancel"), this);
  cancelBtn->setObjectName("dangerBtn");
  connect(cancelBtn, &QPushButton::clicked, [this]() {
    selectedType = None;
    reject();
  });
  layout->addWidget(cancelBtn);

  // Make it modal-like behavior for selection but not blocking the whole system
  setWindowModality(Qt::ApplicationModal);
}

ScanPromptDialog::ScanType ScanPromptDialog::getSelectedScanType() const {
  return selectedType;
}
