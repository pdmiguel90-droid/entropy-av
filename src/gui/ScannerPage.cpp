// SPDX-License-Identifier: GPL-3.0-or-later

#include "ScannerPage.hpp"
#include "StyledDialog.hpp"
#include "ThemeManager.hpp"
#include "ui_ScannerPage.h"

#include "DeviceMonitor.hpp"
#include <QDir>
#include <QFileDialog>
#include <QGroupBox>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QProcess>
#include <QPushButton>
#include <QSvgRenderer>

static QPixmap loadSvgIcon(const QString &path, int size) {
  QSvgRenderer r(path);
  QPixmap pm(size, size);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  r.render(&p);
  p.end();
  return pm;
}

ScannerPage::ScannerPage(QWidget *parent)
    : QWidget(parent), ui(new Ui::ScannerPage) {
  ui->setupUi(this);

  connect(&ThemeManager::instance(), &ThemeManager::themeChanged, this, &ScannerPage::reloadTheme);

  // Add scan options
  m_scanItems.clear();
  auto addScanItem = [&](const QString &title, const QString &desc, const QString &icon, int type) {
    auto *w = createScanItem(title, desc, icon, type);
    ui->scanOptionsLayout->addWidget(w);
    m_scanItems.append(w);
  };
  addScanItem(tr("Quick Scan"),        tr("Analyze critical system areas."),          ":/icons/quick_scan.svg",  1);
  addScanItem(tr("Full Scan"),         tr("Deep analysis of all storage devices."),    ":/icons/full_scan.svg",   2);
  addScanItem(tr("Custom Scan"),       tr("Analyze a specific folder or file."),       ":/icons/scan.svg",        3);
  addScanItem(tr("Active Processes"),  tr("Scan all running system processes."),       ":/icons/process.svg",     4);

  // Remove the old global progress container if it exists in UI
  if (ui->scanProgressContainer)
    ui->scanProgressContainer->hide();

  ui->scanProgressContainer->setVisible(false);

  auto &tm = ThemeManager::instance();
  ui->mountDeviceBtn->setObjectName("successBtn");
  ui->extractDeviceBtn->setObjectName("dangerBtn");
  ui->cancelScanBtn->setObjectName("dangerBtn");
  ui->scanStatusLabel->setStyleSheet(
      QString("font-size: 13px; font-weight: bold; color: %1;")
          .arg(tm.color("accent")));
  ui->scanStatsLabel->setStyleSheet(
      QString("font-size: 11px; color: %1;").arg(tm.color("text_secondary")));

  connect(ui->cancelScanBtn, &QPushButton::clicked, this,
          &ScannerPage::onCancelClicked);

  connect(ui->refreshDevicesBtn, &QPushButton::clicked, this,
          &ScannerPage::onRefreshDevicesClicked);
  connect(ui->extractDeviceBtn, &QPushButton::clicked, this,
          &ScannerPage::onExtractDeviceClicked);
  connect(ui->mountDeviceBtn, &QPushButton::clicked, this,
          &ScannerPage::onMountDeviceClicked);

  refreshDeviceList();
}

ScannerPage::~ScannerPage() { delete ui; }

QWidget *ScannerPage::createScanItem(QString title, QString desc, QString iconPath,
                                     int type) {
  auto &tm = ThemeManager::instance();

  QGroupBox *box = new QGroupBox();
  box->setStyleSheet(QString("QGroupBox { background-color: %1; border: 1px "
                             "solid %2; border-radius: 8px; padding: 10px; }")
                         .arg(tm.color("bg_secondary"), tm.color("border")));
  QVBoxLayout *mainV = new QVBoxLayout(box);

  QHBoxLayout *h = new QHBoxLayout();
  QLabel *i = new QLabel();
  i->setPixmap(loadSvgIcon(iconPath, 32));
  i->setFixedSize(40, 40);
  h->addWidget(i);

  QVBoxLayout *v = new QVBoxLayout();
  v->setSpacing(2);
  QLabel *t = new QLabel(title);
  t->setStyleSheet(QString("font-size: 15px; font-weight: bold; color: %1;")
                       .arg(tm.color("text_primary")));
  QLabel *d = new QLabel(desc);
  d->setStyleSheet(QString("font-size: 11px; color: %1;")
                       .arg(tm.color("text_secondary")));
  v->addWidget(t);
  v->addWidget(d);
  h->addLayout(v);
  h->addStretch();

  QPushButton *btn = new QPushButton(tr("Start"));
  btn->setFixedSize(100, 32);

  QPushButton *cancelBtn = new QPushButton(tr("Cancel"));
  cancelBtn->setObjectName("dangerBtn");
  cancelBtn->setFixedSize(80, 32);
  cancelBtn->hide();

  QPushButton *pauseBtn = new QPushButton(tr("Pause"));
  pauseBtn->setObjectName("warningBtn");
  pauseBtn->setFixedSize(80, 32);
  pauseBtn->hide();

  h->addWidget(btn);
  h->addWidget(pauseBtn);
  h->addWidget(cancelBtn);
  mainV->addLayout(h);

  QProgressBar *bar = new QProgressBar();
  bar->setFixedHeight(4);
  bar->hide();
  mainV->addWidget(bar);

  QLabel *fileLabel = new QLabel();
  fileLabel->setStyleSheet(QString("font-size: 10px; color: %1; font-style: italic;")
                               .arg(tm.color("text_muted")));
  fileLabel->setFixedHeight(15);
  fileLabel->hide();
  mainV->addWidget(fileLabel);

  ScanUI sui;
  sui.bar = bar;
  sui.fileLabel = fileLabel;
  sui.startBtn = btn;
  sui.cancelBtn = cancelBtn;
  sui.pauseBtn = pauseBtn;
  scanUIs[type] = sui;

  if (type == 1)
    connect(btn, &QPushButton::clicked, this, &ScannerPage::onQuickScanClicked);
  else if (type == 2)
    connect(btn, &QPushButton::clicked, this, &ScannerPage::onFullScanClicked);
  else if (type == 3)
    connect(btn, &QPushButton::clicked, this,
            &ScannerPage::onCustomScanClicked);
  else if (type == 4)
    connect(btn, &QPushButton::clicked, this,
            &ScannerPage::onProcessScanClicked);

  connect(cancelBtn, &QPushButton::clicked, this,
          &ScannerPage::onCancelClicked);

  connect(pauseBtn, &QPushButton::clicked, this, [this, pauseBtn]() {
    if (pauseBtn->text() == tr("Pause") || pauseBtn->text() == "Pause" || pauseBtn->text() == "Pausar") {
      pauseBtn->setText(tr("Resume"));
      emit requestPauseScan();
    } else {
      pauseBtn->setText(tr("Pause"));
      emit requestResumeScan();
    }
  });

  return box;
}

void ScannerPage::updateScanStatus(const QString &status) {
  if (ui->scanStatusLabel) {
    ui->scanStatusLabel->setText(status);
  }
}

void ScannerPage::setStatsText(const QString &text) {
  if (ui->scanStatsLabel) {
    ui->scanStatsLabel->setText(text);
  }
}

void ScannerPage::onQuickScanClicked() {
  // Quick Scan: common infection vectors, queued sequentially
  QString downloads = QDir::homePath() + "/Downloads";
  if (QDir(downloads).exists())
    emit requestScan(3, downloads);  // recursive

  if (QDir("/tmp").exists())
    emit requestScan(2, "/tmp");     // recursive

  emit requestScan(4, "proc");       // process scan
}

void ScannerPage::onFullScanClicked() {
  // Full Scan: Ask which device
  QStringList deviceNames;
  QStringList devicePaths;

  // Collect from the list widget data
  QVector<bool> isMounted;
  for (int i = 0; i < ui->deviceList->count(); ++i) {
    QListWidgetItem *item = ui->deviceList->item(i);
    QString path = item->data(Qt::UserRole).toString();
    if (!path.isEmpty()) {
      deviceNames << item->text().trimmed();
      QString mp = item->data(Qt::UserRole + 2).toString();
      devicePaths << (mp.isEmpty() ? path : mp);
      isMounted << !mp.isEmpty();
    }
  }

  if (deviceNames.isEmpty()) {
    StyledDialog::warning(this, tr("Full Scan"),
                         tr("No removable devices found to scan."));
    return;
  }

  bool ok;
  QString selection =
      QInputDialog::getItem(this, tr("Select Device for Full Scan"),
                            tr("Devices:"), deviceNames, 0, false, &ok);
  if (ok && !selection.isEmpty()) {
    int idx = deviceNames.indexOf(selection);
    if (idx != -1) {
      if (!isMounted.value(idx, false)) {
        StyledDialog::warning(this, tr("Device Not Mounted"),
                             tr("The selected device is not mounted.\n\n"
                                "Please mount it first using the \"Mount\" "
                                "button below the device list."));
        return;
      }
      emit requestScan(2, devicePaths[idx]);
    }
  }
}

void ScannerPage::onCustomScanClicked() {
  QString path =
      QFileDialog::getExistingDirectory(this, tr("Select Folder to Scan"));
  if (!path.isEmpty())
    emit requestScan(3, path);
}

void ScannerPage::onProcessScanClicked() {
  emit requestScan(4, "proc");
}

void ScannerPage::onCancelClicked() { emit requestCancelScan(); }

void ScannerPage::refreshDeviceList() {
  ui->deviceList->clear();

  QProcess lsblk;
  lsblk.start("lsblk", QStringList() << "-J"
                                     << "-o"
                                     << "NAME,MOUNTPOINT,RM,SIZE,MODEL");
  if (!lsblk.waitForFinished())
    return;

  QJsonDocument doc = QJsonDocument::fromJson(lsblk.readAllStandardOutput());
  QJsonArray devices = doc.object()["blockdevices"].toArray();

  for (const QJsonValue &v : devices) {
    QJsonObject obj = v.toObject();
    bool isRemovable = obj["rm"].toBool();
    if (!isRemovable)
      continue;

    QString devName = obj["name"].toString();
    QString size = obj["size"].toString();
    QString model = obj["model"].toString();
    QString mountPoint = obj["mountpoint"].toString();

    // Handle children (partitions)
    QJsonArray children = obj["children"].toArray();
    if (children.isEmpty()) {
      QListWidgetItem *item = new QListWidgetItem(ui->deviceList);
      QString status = mountPoint.isEmpty() ? tr("Not Mounted") : mountPoint;
      item->setText(QString("%1 (%2) - %3 [%4]")
                        .arg(devName)
                        .arg(model)
                        .arg(size)
                        .arg(status));
      item->setData(Qt::UserRole, "/dev/" + devName);
      item->setData(Qt::UserRole + 1, mountPoint.isEmpty()); // Is unmounted?
      item->setData(Qt::UserRole + 2, mountPoint);           // Mount point
    } else {
      for (const QJsonValue &cv : children) {
        QJsonObject cobj = cv.toObject();
        QString cName = cobj["name"].toString();
        QString cSize = cobj["size"].toString();
        QString cMount = cobj["mountpoint"].toString();

        QListWidgetItem *item = new QListWidgetItem(ui->deviceList);
        QString status = cMount.isEmpty() ? tr("Not Mounted") : cMount;
        item->setText(
            QString("  └─ %1 (%2) [%3]").arg(cName).arg(cSize).arg(status));
        item->setData(Qt::UserRole, "/dev/" + cName);
        item->setData(Qt::UserRole + 1, cMount.isEmpty());
        item->setData(Qt::UserRole + 2, cMount);              // Mount point
      }
    }
  }

  if (ui->deviceList->count() == 0) {
    ui->deviceList->addItem(tr("No removable devices found."));
  }
}

void ScannerPage::onRefreshDevicesClicked() { refreshDeviceList(); }

void ScannerPage::onMountDeviceClicked() {
  QListWidgetItem *item = ui->deviceList->currentItem();
  if (!item || item->data(Qt::UserRole).toString().isEmpty())
    return;

  bool isUnmounted = item->data(Qt::UserRole + 1).toBool();
  if (!isUnmounted) {
    StyledDialog::information(this, tr("Info"),
                             tr("Device is already mounted."));
    return;
  }

  QString devNode = item->data(Qt::UserRole).toString();
  QProcess::execute("udisksctl", QStringList() << "mount"
                                               << "-b" << devNode);
  refreshDeviceList();
}

void ScannerPage::onExtractDeviceClicked() {
  QListWidgetItem *item = ui->deviceList->currentItem();
  if (!item || item->data(Qt::UserRole).toString().isEmpty())
    return;

  bool isUnmounted = item->data(Qt::UserRole + 1).toBool();
  QString devNode = item->data(Qt::UserRole).toString();

  if (isUnmounted) {
    QProcess::execute("udisksctl", QStringList() << "power-off"
                                                 << "-b" << devNode);
    StyledDialog::information(this, tr("Success"),
                             tr("Device %1 powered off.").arg(devNode));
  } else {
    QProcess::execute("udisksctl", QStringList() << "unmount"
                                                 << "-b" << devNode);
    StyledDialog::information(this, tr("Success"),
                             tr("Device %1 unmounted.").arg(devNode));
  }
  refreshDeviceList();
}

void ScannerPage::updateProgress(int type, int value) {
  if (scanUIs.contains(type)) {
    scanUIs[type].bar->setValue(value);
  }
}

void ScannerPage::showProgress(int type, bool show) {
  if (scanUIs.contains(type)) {
    activeScanType = show ? type : -1;
    scanUIs[type].bar->setVisible(show);
    scanUIs[type].fileLabel->setVisible(show);
    scanUIs[type].cancelBtn->setVisible(show);
    scanUIs[type].pauseBtn->setVisible(show);
    scanUIs[type].startBtn->setVisible(!show);
    if (show) {
      scanUIs[type].pauseBtn->setText(tr("Pause"));
      scanUIs[type].bar->setRange(0, 0); // Indeterminate
      scanUIs[type].fileLabel->setText(tr("Initializing..."));
    } else {
      scanUIs[type].bar->setRange(0, 100);
      scanUIs[type].bar->setValue(0);
      scanUIs[type].fileLabel->clear();
    }
  }
}

void ScannerPage::updateProgress(int value) {
  if (activeScanType != -1) {
    updateProgress(activeScanType, value);
  }
}

void ScannerPage::showProgress(bool show) {
  int type = activeScanType;
  if (type == -1 && show) type = 1; // default to Quick Scan type
  showProgress(type, show);
}

void ScannerPage::updateCurrentFile(const QString &file) {
  if (activeScanType != -1 && scanUIs.contains(activeScanType)) {
    // Truncate if too long logic could go here, but for now full path or
    // generic elision by QLabel if set? Let's just set the text. Ideally we
    // want "Analyzing: .../filename"
    QString text = tr("Analyzing: %1").arg(file);
    QFontMetrics metrics(scanUIs[activeScanType].fileLabel->font());
    QString elided = metrics.elidedText(
        text, Qt::ElideMiddle, scanUIs[activeScanType].fileLabel->width());
    scanUIs[activeScanType].fileLabel->setText(elided);
  }
}

void ScannerPage::reloadTheme() {
  auto &tm = ThemeManager::instance();
  auto C = [&](const QString &k) { return tm.color(k); };

  ui->scanStatusLabel->setStyleSheet(
      QString("font-size: 16px; font-weight: bold; color: %1;").arg(C("accent")));
  ui->scanStatsLabel->setStyleSheet(
      QString("font-size: 12px; color: %1; margin-top: 4px;").arg(C("text_secondary")));

  for (auto *item : m_scanItems) {
    item->setStyleSheet(
        QString("QWidget { background: %1; border-radius: 12px; padding: 16px; }")
            .arg(C("bg_secondary")));
    auto labels = item->findChildren<QLabel *>();
    if (labels.size() > 0) labels[0]->setStyleSheet(
        QString("font-size: 15px; font-weight: 700; color: %1;")
            .arg(C("text_primary")));
    if (labels.size() > 1) labels[1]->setStyleSheet(
        QString("font-size: 12px; color: %1; margin-top: 2px;")
            .arg(C("text_secondary")));
  }
}
