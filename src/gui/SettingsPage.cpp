// SPDX-License-Identifier: GPL-3.0-or-later

#include "SettingsPage.hpp"
#include "CloudSignatureManager.hpp"
#include "StyledDialog.hpp"

#include "ProcessKnowledgeBase.hpp"
#include "SettingsManager.hpp"
#include "SignatureDatabase.hpp"
#include "ThemeManager.hpp"
#include "UpdateManager.hpp"
#include "ui_SettingsPage.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCursor>
#include <QDateTime>
#include <QDebug>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QGroupBox>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

void setupButtonCursor(QPushButton *btn) {
  if (btn)
    btn->setCursor(Qt::PointingHandCursor);
}

void setupCheckboxCursor(QCheckBox *cb) {
  if (cb)
    cb->setCursor(Qt::PointingHandCursor);
}

SettingsPage::SettingsPage(SignatureDatabase &db, UpdateManager *updManager,
                           QWidget *parent)
    : QWidget(parent), ui(new Ui::SettingsPage), signatureDb(db),
      updateManager(updManager) {
  ui->setupUi(this);

  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };

  // Replace scroll area content with sidebar + stacked widget
  QWidget *oldWidget = ui->scrollArea->takeWidget();
  delete oldWidget;

  QWidget *mainWidget = new QWidget();
  QHBoxLayout *mainLayout = new QHBoxLayout(mainWidget);
  mainLayout->setContentsMargins(0, 0, 0, 0);
  mainLayout->setSpacing(0);

  // === Sidebar ===
  QListWidget *sidebar = new QListWidget();
  sidebar->setObjectName("settingsSidebar");
  sidebar->setFixedWidth(180);
  sidebar->setCursor(Qt::PointingHandCursor);
  sidebar->setStyleSheet(
      QString("QListWidget { background-color: %1; color: %2; "
              "border: none; border-right: 1px solid %3; font-size: 13px; } "
              "QListWidget::item { padding: 14px 18px; border-bottom: 1px solid %3; } "
              "QListWidget::item:selected { background-color: %4; color: %5; }")
          .arg(C("bg_primary"), C("text_primary"), C("border"), C("accent"), "#fff"));

  QStringList sections = {
    tr("Appearance"),
    tr("Updates"),
    tr("Automatic Updates"),
    tr("Cloud Services"),
    tr("Heuristic Sensitivity"),
    tr("Notifications"),
    tr("Process Whitelist"),
    tr("Cross-Platform Threats")
  };
  for (const QString &s : sections) {
    sidebar->addItem(s);
  }
  sidebar->setCurrentRow(0);

  // === Stacked Widget ===
  QStackedWidget *stack = new QStackedWidget();
  stack->setStyleSheet(QString("background-color: %1;").arg(C("bg_secondary")));

  // Lambda to create a scrollable page for a group
  auto makePage = [&](QGroupBox *group) -> QWidget* {
    QWidget *page = new QWidget();
    QVBoxLayout *pageLayout = new QVBoxLayout(page);
    pageLayout->setContentsMargins(20, 20, 20, 20);
    pageLayout->addWidget(group);
    pageLayout->addStretch();
    return page;
  };

  // =====================================================
  // PAGE 0: APPEARANCE
  // =====================================================
  QGroupBox *appearanceGroup = new QGroupBox(tr("Appearance"));
  m_groups.append(appearanceGroup);
  appearanceGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *appearanceLayout = new QVBoxLayout();

  // Theme
  QHBoxLayout *themeLayout = new QHBoxLayout();
  QLabel *themeLabel = new QLabel(tr("Theme:"));
  themeLabel->setStyleSheet("font-weight: bold;");
  QComboBox *tCb = new QComboBox();
  QStringList themes = ThemeManager::instance().availableThemes();
  tCb->addItems(themes);
  tCb->setCurrentText("system");
  tCb->setCursor(Qt::PointingHandCursor);
  connect(tCb, &QComboBox::currentTextChanged, [](const QString &theme) {
    ThemeManager::instance().applyTheme(theme);
  });
  themeLayout->addWidget(themeLabel);
  themeLayout->addWidget(tCb);
  themeLayout->addStretch();
  appearanceLayout->addLayout(themeLayout);

  appearanceGroup->setLayout(appearanceLayout);
  stack->addWidget(makePage(appearanceGroup));

  // =====================================================
  // PAGE 1: UPDATES
  // =====================================================
  QGroupBox *updateGroup = new QGroupBox(tr("Updates"));
  m_groups.append(updateGroup);
  updateGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *updateLayout = new QVBoxLayout();

  // Direct Download Buttons
  QLabel *downloadLabel = new QLabel(tr("📥 Download ClamAV Database:"));
  downloadLabel->setStyleSheet(
      QString("font-weight: bold; color: %1;").arg(C("text_primary")));
  updateLayout->addWidget(downloadLabel);

  QWidget *directDownloadWidget = new QWidget();
  QHBoxLayout *directDownloadLayout = new QHBoxLayout(directDownloadWidget);

  QPushButton *downloadMainCvdBtn = new QPushButton("main.cvd (~250MB)", this);
  downloadMainCvdBtn->setToolTip("Download main.cvd directly from ClamAV");
  setupButtonCursor(downloadMainCvdBtn);
  connect(downloadMainCvdBtn, &QPushButton::clicked, this, [this]() {
    updateManager->updateFromOnline("https://database.clamav.net/main.cvd");
  });

  QPushButton *downloadDailyCvdBtn = new QPushButton("daily.cvd (~50MB)", this);
  downloadDailyCvdBtn->setToolTip("Download daily.cvd for latest signatures");
  setupButtonCursor(downloadDailyCvdBtn);
  connect(downloadDailyCvdBtn, &QPushButton::clicked, this, [this]() {
    updateManager->updateFromOnline("https://database.clamav.net/daily.cvd");
  });

  directDownloadLayout->addWidget(downloadMainCvdBtn);
  directDownloadLayout->addWidget(downloadDailyCvdBtn);
  directDownloadLayout->addStretch();
  updateLayout->addWidget(directDownloadWidget);

  // Mirrors - Manageable list with add/remove functionality
  QLabel *mirrorLabel = new QLabel(tr("Download Mirrors:"));
  mirrorLabel->setStyleSheet(
      QString("font-weight: bold; color: %1; margin-top: 15px;").arg(C("text_primary")));
  updateLayout->addWidget(mirrorLabel);

  // List widget for mirrors
  QListWidget *mirrorListWidget = new QListWidget();
  mirrorListWidget->setStyleSheet(
      QString("QListWidget { background-color: %1; color: %2; "
              "border: 1px solid %3; border-radius: 8px; font-size: 12px; } "
              "QListWidget::item { padding: 8px; border-bottom: 1px solid %3; } "
              "QListWidget::item:selected { background-color: %4; }")
          .arg(C("bg_secondary"), C("text_primary"), C("border"), C("accent")));
  mirrorListWidget->setMaximumHeight(200);
  mirrorListWidget->setCursor(Qt::PointingHandCursor);
  updateLayout->addWidget(mirrorListWidget);

  // Load mirrors from settings or use defaults
  QStringList savedMirrors =
      SettingsManager::instance().getValue("mirrors").toStringList();
  if (savedMirrors.isEmpty()) {
    savedMirrors = QStringList()
                   << "https://database.clamav.net/main.cvd"
                   << "https://files.clamav.net/main.cvd"
                   << "https://ftp.uni-hannover.de/clamav/main.cvd"
                   << "https://dl.ub.es/clamav/main.cvd"
                   << "https://clamav.mirror.czte.cz/main.cvd"
                   << "https://ftp.halifax.rwth-aachen.de/clamav/main.cvd"
                   << "https://ftp.puc.cl/clamav/main.cvd"
                   << "https://ftp.ugr.es/clamav/main.cvd";
  }

  for (const QString &url : savedMirrors) {
    QString displayName = QUrl(url).host();
    if (displayName.isEmpty())
      displayName = url;
    QListWidgetItem *item =
        new QListWidgetItem(QString("🌐 %1").arg(displayName));
    item->setData(Qt::UserRole, url);
    item->setToolTip(url);
    mirrorListWidget->addItem(item);
  }

  // Mirror management buttons
  QWidget *mirrorButtonsWidget = new QWidget();
  QHBoxLayout *mirrorButtonsLayout = new QHBoxLayout(mirrorButtonsWidget);
  mirrorButtonsLayout->setContentsMargins(0, 5, 0, 5);

  QPushButton *addMirrorBtn = new QPushButton(tr("Add Mirror"), this);
  addMirrorBtn->setObjectName("successBtn");
  setupButtonCursor(addMirrorBtn);
  connect(addMirrorBtn, &QPushButton::clicked, this, [mirrorListWidget, this]() {
    QDialog *dialog = new QDialog(this);
    dialog->setWindowTitle(tr("Add Custom Mirror"));
    dialog->setMinimumWidth(500);
    dialog->setStyleSheet(QString("QDialog { background-color: %1; }").arg(ThemeManager::instance().color("bg_secondary")));

    QVBoxLayout *layout = new QVBoxLayout(dialog);

    QLabel *label = new QLabel(tr("Enter the mirror URL:"));
    label->setStyleSheet(
        QString("color: %1; font-size: 14px; margin-bottom: 10px;").arg(ThemeManager::instance().color("text_primary")));
    layout->addWidget(label);

    QLineEdit *urlEdit = new QLineEdit();
    urlEdit->setPlaceholderText(tr("https://example.com/clamav/main.cvd"));
    urlEdit->setStyleSheet(
        QString("padding: 10px; border: 1px solid %1; border-radius: 5px; "
                "background-color: %2; color: %3;")
            .arg(ThemeManager::instance().color("border"),
                 ThemeManager::instance().color("bg_primary"),
                 ThemeManager::instance().color("text_primary")));
    layout->addWidget(urlEdit);

    QLabel *tipLabel =
        new QLabel(tr("The URL must point to a .cvd or .ndb file"));
    tipLabel->setStyleSheet(
        QString("color: %1; font-size: 11px; margin-top: 5px;").arg(ThemeManager::instance().color("text_muted")));
    layout->addWidget(tipLabel);

    QDialogButtonBox *buttons =
        new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->setStyleSheet(
        QString("QPushButton { background-color: %1; color: %2; padding: 8px "
                "20px; border-radius: 5px; font-weight: bold; }")
            .arg(ThemeManager::instance().color("accent"),
                 ThemeManager::instance().color("text_primary")));
    connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    layout->addWidget(buttons);

    if (dialog->exec() == QDialog::Accepted &&
        !urlEdit->text().trimmed().isEmpty()) {
      QString url = urlEdit->text().trimmed();
      if (!url.startsWith("http://") && !url.startsWith("https://")) {
        url = "https://" + url;
      }
      QString displayName = QUrl(url).host();
      if (displayName.isEmpty())
        displayName = "Custom";

          QListWidgetItem *item =
              new QListWidgetItem(QString("🌐 %1").arg(displayName));
      item->setData(Qt::UserRole, url);
      item->setToolTip(url);
      mirrorListWidget->addItem(item);

      // Save to settings
      QStringList urls;
      for (int i = 0; i < mirrorListWidget->count(); ++i) {
        urls << mirrorListWidget->item(i)->data(Qt::UserRole).toString();
      }
      SettingsManager::instance().setValue("mirrors", urls);
    }
    dialog->deleteLater();
  });

  QPushButton *removeMirrorBtn = new QPushButton(tr("Remove Mirror"), this);
  removeMirrorBtn->setObjectName("dangerBtn");
  setupButtonCursor(removeMirrorBtn);
  connect(removeMirrorBtn, &QPushButton::clicked, this, [mirrorListWidget, this]() {
    int currentRow = mirrorListWidget->currentRow();
    if (currentRow >= 0) {
      if (StyledDialog::question(
          this, tr("Remove Mirror"),
          tr("Are you sure you want to remove this mirror?\n\n") +
              mirrorListWidget->currentItem()->toolTip())) {
        delete mirrorListWidget->takeItem(currentRow);

        // Save to settings
        QStringList urls;
        for (int i = 0; i < mirrorListWidget->count(); ++i) {
          urls << mirrorListWidget->item(i)->data(Qt::UserRole).toString();
        }
        SettingsManager::instance().setValue("mirrors", urls);
      }
    } else {
      StyledDialog::warning(this, tr("Selection Required"),
                           tr("Select a mirror from the list to remove."));
    }
  });

  QPushButton *downloadFromMirrorBtn =
      new QPushButton(tr("Download from Selection"), this);
  downloadFromMirrorBtn->setObjectName("warningBtn");
  setupButtonCursor(downloadFromMirrorBtn);
  connect(
      downloadFromMirrorBtn, &QPushButton::clicked, this,
      [mirrorListWidget, this]() {
        int currentRow = mirrorListWidget->currentRow();
        if (currentRow >= 0) {
          QString url =
              mirrorListWidget->item(currentRow)->data(Qt::UserRole).toString();
          updateManager->updateFromOnline(url);
        } else {
          StyledDialog::warning(
              this, tr("Selection Required"),
              tr("Select a mirror from the list to download from."));
        }
      });

  mirrorButtonsLayout->addWidget(addMirrorBtn);
  mirrorButtonsLayout->addWidget(removeMirrorBtn);
  mirrorButtonsLayout->addWidget(downloadFromMirrorBtn);
  mirrorButtonsLayout->addStretch();
  updateLayout->addWidget(mirrorButtonsWidget);

  // Mirror count label
  QLabel *mirrorCountLabel = new QLabel(
      tr("Total mirrors: %1").arg(mirrorListWidget->count()));
  mirrorCountLabel->setStyleSheet(
      QString("color: %1; font-size: 11px; margin-top: 5px;").arg(C("text_muted")));
  updateLayout->addWidget(mirrorCountLabel);

  // ClamAV attribution
  QLabel *clamavAttrib = new QLabel(
    tr("Signature databases provided by ClamAV (GPLv2).\n"
       "This product uses ClamAV signature data but is not affiliated\n"
       "with or endorsed by the ClamAV project."));
  clamavAttrib->setStyleSheet(
      QString("color: %1; font-size: 10px; font-style: italic; "
              "margin-top: 10px; margin-bottom: 5px;").arg(C("text_muted")));
  clamavAttrib->setWordWrap(true);
  updateLayout->addWidget(clamavAttrib);

  // Local File Update

  // Local File Update
  QLabel *localLabel = new QLabel(tr("📂 Update from Local File:"));
  localLabel->setStyleSheet(
      QString("font-weight: bold; color: %1; margin-top: 15px;").arg(C("text_primary")));
  updateLayout->addWidget(localLabel);

  QLabel *tipLabel = new QLabel(
      tr("💡 Tip: Download manually from https://www.clamav.net/downloads if "
         "automatic download fails"));
  tipLabel->setStyleSheet(
      QString("color: %1; font-size: 11px;").arg(C("text_muted")));
  tipLabel->setWordWrap(true);
  updateLayout->addWidget(tipLabel);

  QWidget *localWidget = new QWidget();
  QHBoxLayout *localLayout = new QHBoxLayout(localWidget);

  QPushButton *updateLocalBtn =
      new QPushButton(tr("Select File .cvd / .ndb"), this);
  setupButtonCursor(updateLocalBtn);
  connect(updateLocalBtn, &QPushButton::clicked, this, [this]() {
    QString f = QFileDialog::getOpenFileName(
        this, tr("Select Database"), "",
        tr("ClamAV Files (*.ndb *.hdb *.cvd *.cln)"));
    if (!f.isEmpty()) {
      updateManager->updateFromLocalFile(f);
    }
  });

  localLayout->addWidget(updateLocalBtn);
  localLayout->addStretch();
  updateLayout->addWidget(localWidget);

  updateGroup->setLayout(updateLayout);
  stack->addWidget(makePage(updateGroup));

  // =====================================================
  // PAGE 2: AUTOMATIC UPDATES
  // =====================================================
  QGroupBox *autoUpdateGroup = new QGroupBox(tr("Automatic Updates"));
  m_groups.append(autoUpdateGroup);
  autoUpdateGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *autoUpdateLayout = new QVBoxLayout();

  QLabel *autoDesc = new QLabel(
      tr("Automatically check for and download signature database updates."));
  autoDesc->setStyleSheet(
      QString("color: %1; font-size: 12px; margin-bottom: 10px;").arg(C("text_secondary")));
  autoDesc->setWordWrap(true);
  autoUpdateLayout->addWidget(autoDesc);

  // Enable checkbox
  QCheckBox *autoUpdateCb = new QCheckBox(tr("Enable automatic updates"));
  autoUpdateCb->setChecked(
      SettingsManager::instance().getAutoUpdateEnabled());
  setupCheckboxCursor(autoUpdateCb);
  autoUpdateLayout->addWidget(autoUpdateCb);

  // Interval selector
  QWidget *intervalWidget = new QWidget();
  QHBoxLayout *intervalLayout = new QHBoxLayout(intervalWidget);
  intervalLayout->setContentsMargins(0, 5, 0, 5);

  QLabel *intervalLabel = new QLabel(tr("Check interval:"));
  intervalLabel->setStyleSheet(
      QString("color: %1; font-size: 13px; font-weight: bold;").arg(C("text_secondary")));

  QComboBox *intervalCombo = new QComboBox();
  intervalCombo->addItem(tr("Every 6 hours"), 6);
  intervalCombo->addItem(tr("Every 12 hours"), 12);
  intervalCombo->addItem(tr("Every 24 hours (recommended)"), 24);
  intervalCombo->addItem(tr("Every 48 hours"), 48);
  intervalCombo->addItem(tr("Weekly"), 168);

  int currentHours = SettingsManager::instance().getAutoUpdateIntervalHours();
  int idx = intervalCombo->findData(currentHours);
  if (idx >= 0)
    intervalCombo->setCurrentIndex(idx);
  intervalCombo->setCursor(Qt::PointingHandCursor);
  intervalCombo->setEnabled(autoUpdateCb->isChecked());

  intervalLayout->addWidget(intervalLabel);
  intervalLayout->addWidget(intervalCombo, 1);
  intervalLayout->addStretch();
  autoUpdateLayout->addWidget(intervalWidget);

  // Status label
  QString statusText;
  if (UpdateManager::instance().getDatabaseDate().isValid()) {
    statusText = tr("Database last updated: %1 | Status: %2")
                     .arg(UpdateManager::instance().getDatabaseDate().toString("yyyy-MM-dd"))
                     .arg(UpdateManager::instance().getStatusString());
  } else {
    statusText = tr("Database not installed yet.");
  }
  QLabel *statusLabel = new QLabel(statusText);
  statusLabel->setStyleSheet(
      QString("color: %1; font-size: 11px; padding: 5px;").arg(C("text_muted")));
  statusLabel->setWordWrap(true);
  autoUpdateLayout->addWidget(statusLabel);

  // Check Now button
  QPushButton *checkNowBtn = new QPushButton(tr("Check Now"), this);
  checkNowBtn->setObjectName("successBtn");
  setupButtonCursor(checkNowBtn);
  connect(checkNowBtn, &QPushButton::clicked, this, [this, statusLabel]() {
    emit manualCheckRequested();
    statusLabel->setText(tr("Checking..."));
    // Update status after a delay
    QTimer::singleShot(15000, this, [statusLabel]() {
      if (UpdateManager::instance().getDatabaseDate().isValid()) {
        statusLabel->setText(
            tr("Database last updated: %1 | Status: %2")
                .arg(UpdateManager::instance().getDatabaseDate().toString("yyyy-MM-dd"))
                .arg(UpdateManager::instance().getStatusString()));
      }
    });
  });
  autoUpdateLayout->addWidget(checkNowBtn);

  // Connect enable/disable
  connect(autoUpdateCb, &QCheckBox::toggled, this,
          [intervalCombo](bool checked) {
            SettingsManager::instance().setAutoUpdateEnabled(checked);
            intervalCombo->setEnabled(checked);
            if (checked) {
              int h = intervalCombo->currentData().toInt();
              UpdateManager::instance().startAutoUpdate(h * 3600000);
            } else {
              UpdateManager::instance().stopAutoUpdate();
            }
          });

  connect(intervalCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
          this, [this]() {
            QComboBox *cb = qobject_cast<QComboBox *>(sender());
            if (!cb) return;
            int hours = cb->currentData().toInt();
            SettingsManager::instance().setAutoUpdateIntervalHours(hours);
            if (SettingsManager::instance().getAutoUpdateEnabled()) {
              UpdateManager::instance().startAutoUpdate(hours * 3600000);
            }
          });

  autoUpdateGroup->setLayout(autoUpdateLayout);
  stack->addWidget(makePage(autoUpdateGroup));

  // =====================================================
  // PAGE 3: CLOUD SERVICES
  // =====================================================
  QGroupBox *cloudGroup = new QGroupBox(tr("Cloud Services"));
  m_groups.append(cloudGroup);
  cloudGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *cloudLayout = new QVBoxLayout();

  // VirusTotal API
  QHBoxLayout *vtLayout = new QHBoxLayout();
  QLabel *vtLabel = new QLabel(tr("VirusTotal API Key:"));
  vtLabel->setStyleSheet("font-weight: bold;");
  QLineEdit *cloudApiKeyEdit = new QLineEdit();
  cloudApiKeyEdit->setText(SettingsManager::instance().getCloudApiKey());
  cloudApiKeyEdit->setEchoMode(QLineEdit::PasswordEchoOnEdit);
  cloudApiKeyEdit->setPlaceholderText(tr("Optional"));
  connect(cloudApiKeyEdit, &QLineEdit::textChanged, [](const QString &text) {
    SettingsManager::instance().setCloudApiKey(text);
  });
  vtLayout->addWidget(vtLabel);
  vtLayout->addWidget(cloudApiKeyEdit);
  cloudLayout->addLayout(vtLayout);

  // EntropyCloud
  QWidget *cloudSettingsWidget = new QWidget();
  QHBoxLayout *cloudSettingsLayout = new QHBoxLayout(cloudSettingsWidget);

  QPushButton *updateCloudBtn =
      new QPushButton(tr("Update EntropyCloud Database"), this);
  setupButtonCursor(updateCloudBtn);
  connect(updateCloudBtn, &QPushButton::clicked, this, []() {
    CloudSignatureManager::instance().updateFromOnline(
        "https://entropy-av-security.net/api/v1/cloud_signatures.txt");
  });

  m_cloudEnabledCb = new QCheckBox(tr("Enable Cloud Scanning"), this);
  m_cloudEnabledCb->setChecked(SettingsManager::instance().getCloudEnabled());
  setupCheckboxCursor(m_cloudEnabledCb);
  connect(m_cloudEnabledCb, &QCheckBox::toggled, [](bool checked) {
    SettingsManager::instance().setCloudEnabled(checked);
  });

  connect(&SettingsManager::instance(), &SettingsManager::settingsChanged,
          this, [this]() {
    m_cloudEnabledCb->setChecked(
        SettingsManager::instance().getCloudEnabled());
  });

  cloudSettingsLayout->addWidget(updateCloudBtn);
  cloudSettingsLayout->addWidget(m_cloudEnabledCb);
  cloudSettingsLayout->addStretch();
  cloudLayout->addWidget(cloudSettingsWidget);

  cloudGroup->setLayout(cloudLayout);
  stack->addWidget(makePage(cloudGroup));

  // =====================================================
  // PAGE 4: HEURISTIC SENSITIVITY
  // =====================================================
  QGroupBox *heuristicGroup = new QGroupBox(tr("Heuristic Sensitivity"));
  m_groups.append(heuristicGroup);
  heuristicGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *heuristicLayout = new QVBoxLayout();

  QLabel *heuristicDesc = new QLabel(
      "Adjust how sensitive the heuristic analysis should be when detecting "
      "unknown threats. Enable/disable heuristics from the Protection tab.");
  heuristicDesc->setStyleSheet(
      QString("color: %1; font-size: 12px; margin-bottom: 10px;").arg(C("text_secondary")));
  heuristicDesc->setWordWrap(true);
  heuristicLayout->addWidget(heuristicDesc);

  // Heuristic Sensitivity Selector (advanced setting)
  QWidget *sensitivityWidget = new QWidget();
  QHBoxLayout *sensitivityLayout = new QHBoxLayout(sensitivityWidget);
  sensitivityLayout->setContentsMargins(0, 5, 0, 5);
  sensitivityLayout->setSpacing(10);

  QLabel *sensitivityLabel = new QLabel(tr("Sensitivity Level:"));
  sensitivityLabel->setStyleSheet(
      QString("color: %1; font-size: 13px; font-weight: bold;").arg(C("text_secondary")));

  QComboBox *sensitivityCombo = new QComboBox();
  sensitivityCombo->addItem("Low - Fewer false positives", "low");
  sensitivityCombo->addItem("Medium - Balanced (Recommended)", "medium");
  sensitivityCombo->addItem("High - More detections", "high");

  QString currentSensitivity =
      SettingsManager::instance().getHeuristicSensitivity();
  int currentIndex = sensitivityCombo->findData(currentSensitivity);
  if (currentIndex >= 0) {
    sensitivityCombo->setCurrentIndex(currentIndex);
  }
  sensitivityCombo->setCursor(Qt::PointingHandCursor);

  connect(sensitivityCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
          [sensitivityCombo]() {
            QString sensitivity = sensitivityCombo->currentData().toString();
            SettingsManager::instance().setHeuristicSensitivity(sensitivity);
          });

  sensitivityLayout->addWidget(sensitivityLabel);
  sensitivityLayout->addWidget(sensitivityCombo, 1);
  sensitivityLayout->addStretch();
  heuristicLayout->addWidget(sensitivityWidget);

  QLabel *securityNote =
      new QLabel(tr("Tip: Use 'Low' sensitivity if you experience false "
                    "positives. Use 'High' for maximum security."));
  securityNote->setStyleSheet(
      QString("color: %1; font-size: 11px; font-style: italic; margin-top: 10px;").arg(C("text_muted")));
  securityNote->setWordWrap(true);
  heuristicLayout->addWidget(securityNote);

  heuristicGroup->setLayout(heuristicLayout);
  stack->addWidget(makePage(heuristicGroup));

  // =====================================================
  // PAGE 5: NOTIFICATIONS
  // =====================================================
  QGroupBox *notificationsGroup = new QGroupBox(tr("Notifications"));
  m_groups.append(notificationsGroup);
  notificationsGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *notificationsLayout = new QVBoxLayout();

  QCheckBox *interNotifCb = new QCheckBox(tr("Use Interactive Notifications"));
  interNotifCb->setChecked(
      SettingsManager::instance().getInteractiveNotificationsEnabled());
  setupCheckboxCursor(interNotifCb);
  connect(interNotifCb, &QCheckBox::toggled, [](bool checked) {
    SettingsManager::instance().setInteractiveNotificationsEnabled(checked);
  });
  notificationsLayout->addWidget(interNotifCb);

  notificationsGroup->setLayout(notificationsLayout);
  stack->addWidget(makePage(notificationsGroup));

  // =====================================================
  // PAGE 6: PROCESS WHITELIST
  // =====================================================
  QGroupBox *whitelistGroup = new QGroupBox(tr("Process Whitelist"));
  m_groups.append(whitelistGroup);
  whitelistGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *whitelistLayout = new QVBoxLayout();

  // Info
  QLabel *whitelistInfo = new QLabel(this);
  whitelistInfo->setText(
      tr("Trusted: %1 hashes | %2 processes | %3 system processes")
          .arg(ProcessKnowledgeBase::instance().trustedHashCount())
          .arg(ProcessKnowledgeBase::instance().trustedProcessCount())
          .arg(ProcessKnowledgeBase::instance().systemProcessCount()));
  whitelistInfo->setStyleSheet(
      QString("color: %1; font-size: 11px; padding: 5px;").arg(C("text_muted")));
  whitelistLayout->addWidget(whitelistInfo);

  // Update Button
  QPushButton *updateWhitelistBtn =
      new QPushButton(tr("Update from VirusTotal (requires API Key)"), this);
  updateWhitelistBtn->setObjectName("successBtn");
  setupButtonCursor(updateWhitelistBtn);
  connect(updateWhitelistBtn, &QPushButton::clicked, this,
          []() { ProcessKnowledgeBase::instance().updateFromOnline(); });
  whitelistLayout->addWidget(updateWhitelistBtn);

  // Import/Export
  QWidget *importExportWidget = new QWidget();
  QHBoxLayout *importExportLayout = new QHBoxLayout(importExportWidget);

  QPushButton *exportWhitelistBtn = new QPushButton(tr("Export"), this);
  setupButtonCursor(exportWhitelistBtn);
  connect(exportWhitelistBtn, &QPushButton::clicked, this, [this]() {
    QString fileName = QFileDialog::getSaveFileName(
        this, tr("Export Process Whitelist"),
        QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation) +
            "/trusted_processes.json",
        "JSON Files (*.json)");
    if (!fileName.isEmpty()) {
      QFile file(fileName);
      if (file.open(QIODevice::WriteOnly)) {
        QJsonObject obj;
        obj["version"] = "1.0";
        obj["last_updated"] =
            QDateTime::currentDateTime().toString(Qt::ISODate);
        QJsonArray hashes;
        for (const QString &h :
             ProcessKnowledgeBase::instance().getTrustedHashes()) {
          hashes.append(h);
        }
        obj["verified_hashes"] = hashes;
        QJsonDocument doc(obj);
        file.write(doc.toJson(QJsonDocument::Indented));
        file.close();
        StyledDialog::information(
            this, tr("Export Complete"),
            tr("Whitelist exported to:\n%1").arg(fileName));
      }
    }
  });

  QPushButton *importWhitelistBtn = new QPushButton(tr("Import"), this);
  importWhitelistBtn->setObjectName("warningBtn");
  setupButtonCursor(importWhitelistBtn);
  connect(
      importWhitelistBtn, &QPushButton::clicked, this, [this, whitelistInfo]() {
        QString fileName = QFileDialog::getOpenFileName(
            this, tr("Import Process Whitelist"),
            QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation),
            "JSON Files (*.json)");
        if (!fileName.isEmpty()) {
          ProcessKnowledgeBase::instance().loadWhitelistFromFile(fileName);
              whitelistInfo->setText(
                  tr("Trusted: %1 hashes | %2 processes | %3 system processes")
                  .arg(ProcessKnowledgeBase::instance().trustedHashCount())
                  .arg(ProcessKnowledgeBase::instance().trustedProcessCount())
                  .arg(ProcessKnowledgeBase::instance().systemProcessCount()));
          StyledDialog::information(
              this, tr("Import Complete"),
              tr("Whitelist imported from:\n%1").arg(fileName));
        }
      });

  importExportLayout->addWidget(exportWhitelistBtn);
  importExportLayout->addWidget(importWhitelistBtn);
  importExportLayout->addStretch();
  whitelistLayout->addWidget(importExportWidget);

  whitelistGroup->setLayout(whitelistLayout);
  stack->addWidget(makePage(whitelistGroup));

  // =====================================================
  // PAGE 7: CROSS-PLATFORM THREATS
  // =====================================================
  QGroupBox *crossPlatformGroup = new QGroupBox(tr("Cross-Platform Threats"));
  m_groups.append(crossPlatformGroup);
  crossPlatformGroup->setStyleSheet(
      QString("QGroupBox { font-weight: bold; color: %1; }").arg(C("accent")));
  QVBoxLayout *crossPlatformLayout = new QVBoxLayout();

  QLabel *cpDesc = new QLabel(
      tr("On Linux, Windows PE (.exe/.dll) and macOS Mach-O files may match "
         "malware signatures even though they cannot run natively. Control how "
         "these cross-platform detections are reported."));
  cpDesc->setStyleSheet(
      QString("color: %1; font-size: 12px; margin-bottom: 10px;").arg(C("text_secondary")));
  cpDesc->setWordWrap(true);
  crossPlatformLayout->addWidget(cpDesc);

  QCheckBox *showCrossPlatformCb =
      new QCheckBox(tr("Show cross-platform threats (full information)"));
  showCrossPlatformCb->setChecked(
      SettingsManager::instance().getShowCrossPlatformThreats());
  setupCheckboxCursor(showCrossPlatformCb);
  connect(showCrossPlatformCb, &QCheckBox::toggled, [](bool checked) {
    SettingsManager::instance().setShowCrossPlatformThreats(checked);
  });
  crossPlatformLayout->addWidget(showCrossPlatformCb);

  QLabel *cpNote = new QLabel(
      tr("When enabled: threats detected on non-native files are labeled as "
         "[Cross-Platform] for full visibility.\n"
         "When disabled: non-native detections are silently ignored."));
  cpNote->setStyleSheet(
      QString("color: %1; font-size: 11px; font-style: italic; margin-top: 5px;").arg(C("text_muted")));
  cpNote->setWordWrap(true);
  crossPlatformLayout->addWidget(cpNote);

  crossPlatformGroup->setLayout(crossPlatformLayout);
  stack->addWidget(makePage(crossPlatformGroup));

  // === Connect sidebar to stacked widget ===
  connect(sidebar, &QListWidget::currentRowChanged, stack, &QStackedWidget::setCurrentIndex);

  // === Assemble layout ===
  mainLayout->addWidget(sidebar);
  mainLayout->addWidget(stack, 1);
  ui->scrollArea->setWidget(mainWidget);

  connect(&ThemeManager::instance(), &ThemeManager::themeChanged, this, &SettingsPage::reloadTheme);
}

SettingsPage::~SettingsPage() { delete ui; }

void SettingsPage::reloadTheme() {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };

  for (auto *g : m_groups) {
    if (g) g->setStyleSheet(
        QString("QGroupBox { color: %1; font-weight: 600; font-size: 13px; "
                "border: none; margin-top: 12px; padding-top: 20px; }"
                "QGroupBox::title { subcontrol-origin: margin; left: 0; }")
            .arg(C("accent")));
  }
}
