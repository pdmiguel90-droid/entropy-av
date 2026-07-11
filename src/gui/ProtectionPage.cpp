// SPDX-License-Identifier: GPL-3.0-or-later

#include "ProtectionPage.hpp"
#include "MainWindow.hpp"
#include "SettingsManager.hpp"
#include "ThemeManager.hpp"
#include "ui_ProtectionPage.h"

#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QVBoxLayout>

ProtectionPage::ProtectionPage(QWidget *parent)
    : QWidget(parent), ui(new Ui::ProtectionPage) {
  ui->setupUi(this);
  createOptions();

  connect(&SettingsManager::instance(), &SettingsManager::settingsChanged,
          this, &ProtectionPage::refreshOptions);

  connect(&ThemeManager::instance(), &ThemeManager::themeChanged, this, &ProtectionPage::reloadTheme);
}

ProtectionPage::~ProtectionPage() { delete ui; }

void ProtectionPage::createOptions() {
  // Real-Time Protection (Primary Feature)
  ui->optionsLayout->addWidget(createOption(
      tr("Real-Time Protection"),
      tr("Monitor and scan files as they are accessed (RECOMMENDED)."),
      SettingsManager::instance().getRealTimeProtectionEnabled(),
      [](bool enabled) {
        SettingsManager::instance().setRealTimeProtectionEnabled(enabled);
      },
      []() { return SettingsManager::instance().getRealTimeProtectionEnabled(); }));

  // Real-time sub-options (indented)
  QWidget *rtOptionsWidget = new QWidget();
  QVBoxLayout *rtLayout = new QVBoxLayout(rtOptionsWidget);
  rtLayout->setContentsMargins(40, 0, 0, 10);
  rtLayout->setSpacing(5);

  rtLayout->addWidget(createOption(
      tr("Auto-Scan on Access"),
      tr("Automatically scan files when accessed."),
      SettingsManager::instance().getAutoScanEnabled(),
      [](bool enabled) {
        SettingsManager::instance().setAutoScanEnabled(enabled);
      },
      []() { return SettingsManager::instance().getAutoScanEnabled(); }));

  rtLayout->addWidget(createOption(
      tr("Scan on Mount"),
      tr("Scan USB drives when they are inserted."),
      SettingsManager::instance().getScanOnOpenEnabled(),
      [](bool enabled) {
        SettingsManager::instance().setScanOnOpenEnabled(enabled);
      },
      []() { return SettingsManager::instance().getScanOnOpenEnabled(); }));

  // Scan type selector
  QWidget *stRow = new QWidget();
  QHBoxLayout *stLayout = new QHBoxLayout(stRow);
  stLayout->setContentsMargins(40, 0, 0, 10);
  m_scanTypeLabel = new QLabel(tr("Scan Type:"));
  m_scanTypeLabel->setStyleSheet(
      QString("font-size: 13px; font-weight: 600; color: %1;")
          .arg(ThemeManager::instance().color("text_primary")));
  m_scanTypeCombo = new QComboBox();
  m_scanTypeCombo->addItem(tr("Quick"), "quick");
  m_scanTypeCombo->addItem(tr("Deep"), "deep");
  QString curType = SettingsManager::instance().getAutoScanType();
  m_scanTypeCombo->setCurrentIndex(curType == "deep" ? 1 : 0);
  m_scanTypeCombo->setStyleSheet(
      QString("font-size: 12px; padding: 4px 8px; color: %1; background: %2; "
              "border: 1px solid %3; border-radius: 6px;")
          .arg(ThemeManager::instance().color("text_primary"),
               ThemeManager::instance().color("bg_secondary"),
               ThemeManager::instance().color("border")));
  connect(m_scanTypeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
          this, [](int idx) {
            SettingsManager::instance().setAutoScanType(idx == 1 ? "deep" : "quick");
          });
  stLayout->addWidget(m_scanTypeLabel);
  stLayout->addWidget(m_scanTypeCombo);
  stLayout->addStretch();
  rtLayout->addWidget(stRow);

  ui->optionsLayout->addWidget(rtOptionsWidget);

  // Process Monitoring
  ui->optionsLayout->addWidget(createOption(
      tr("Process Monitoring"),
      tr("Monitor running processes for suspicious behavior."),
      SettingsManager::instance().getProcessMonitoringEnabled(),
      [](bool enabled) {
        SettingsManager::instance().setProcessMonitoringEnabled(enabled);
      },
      []() { return SettingsManager::instance().getProcessMonitoringEnabled(); }));

  // Heuristic Analysis
  ui->optionsLayout->addWidget(createOption(
      tr("Heuristic Analysis"),
      tr("Use behavioral analysis to detect unknown threats."),
      SettingsManager::instance().getHeuristicEnabled(),
      [](bool enabled) {
        SettingsManager::instance().setHeuristicEnabled(enabled);
      },
      []() { return SettingsManager::instance().getHeuristicEnabled(); }));

  // Cloud Protection
  ui->optionsLayout->addWidget(createOption(
      tr("Cloud Protection"),
      tr("Query online threat databases for real-time protection."),
      SettingsManager::instance().getCloudEnabled(),
      [](bool enabled) {
        SettingsManager::instance().setCloudEnabled(enabled);
      },
      []() { return SettingsManager::instance().getCloudEnabled(); }));
}

QWidget *ProtectionPage::createOption(
    QString title, QString desc, bool defaultState,
    std::function<void(bool)> setter, std::function<bool()> getter) {
  auto *option = new QWidget();
  auto *layout = new QHBoxLayout(option);
  layout->setContentsMargins(5, 5, 5, 5);

  QCheckBox *cb = new QCheckBox(title);
  cb->setChecked(defaultState);
  cb->setStyleSheet(QString("font-weight: bold; font-size: 13px; color: %1;")
                        .arg(ThemeManager::instance().color("text_primary")));
  layout->addWidget(cb);

  QLabel *descLabel = new QLabel(desc);
  descLabel->setWordWrap(true);
  descLabel->setStyleSheet(
      QString("font-size: 11px; color: %1;")
          .arg(ThemeManager::instance().color("text_secondary")));
  layout->addWidget(descLabel, 1);

  m_bindings.append({cb, getter});
  m_optWidgets.append({cb, descLabel});

  connect(cb, &QCheckBox::toggled, this, [setter](bool checked) {
    setter(checked);
    emit SettingsManager::instance().settingsChanged();
  });

  return option;
}

void ProtectionPage::refreshOptions() {
  for (auto &b : m_bindings) {
    if (b.checkbox) {
      bool newState = b.getter();
      if (b.checkbox->isChecked() != newState) {
        b.checkbox->blockSignals(true);
        b.checkbox->setChecked(newState);
        b.checkbox->blockSignals(false);
      }
    }
  }
}

void ProtectionPage::reloadTheme() {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };

  m_scanTypeLabel->setStyleSheet(
      QString("font-size: 14px; font-weight: 600; color: %1;").arg(C("text_primary")));
  m_scanTypeCombo->setStyleSheet(
      QString("QComboBox { background: %1; border: 1px solid %2; "
              "border-radius: 6px; padding: 6px 10px; color: %3; min-width: 120px; }"
              "QComboBox::drop-down { border: none; }")
          .arg(C("bg_secondary"), C("border"), C("text_primary")));

  for (auto &ow : m_optWidgets) {
    if (ow.cb) ow.cb->setStyleSheet(
        QString("font-size: 14px; font-weight: 600; color: %1;").arg(C("text_primary")));
    if (ow.desc) ow.desc->setStyleSheet(
        QString("font-size: 12px; color: %1; margin-left: 24px;").arg(C("text_secondary")));
  }
}
