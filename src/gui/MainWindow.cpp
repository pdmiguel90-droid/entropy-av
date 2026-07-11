// SPDX-License-Identifier: GPL-3.0-or-later

#include "MainWindow.hpp"
#include "ui_MainWindow.h"

#include "CloudSignatureManager.hpp"
#include "DashboardPage.hpp"
#include "DetailDialog.hpp"
#include "ScanDashboardPage.hpp"

#include "HeuristicLearner.hpp"
#include "NotificationManager.hpp"
#include "ProtectionPage.hpp"
#include "QuarantineManager.hpp"
#include "Sandbox.hpp"
#include "SandboxPage.hpp"
#include "ScanHistoryManager.hpp"
#include "ScanPromptDialog.hpp"
#include "ScanResultDialog.hpp"
#include "ScanSummaryDialog.hpp"
#include "ScannerPage.hpp"
#include "SettingsManager.hpp"
#include "SettingsPage.hpp"
#include "AboutPage.hpp"
#include "StyledDialog.hpp"
#include "SandboxPage.hpp"
#include "NetworkMonitor.hpp"
#include "NetworkPage.hpp"
#include "SignatureDatabase.hpp"
#include "ThemeManager.hpp"
#include "ToolsPage.hpp"
#include "TrayIcon.hpp"
#include "UpdateManager.hpp"
#include "WhitelistManager.hpp"

#include <QApplication>
#include <QCloseEvent>
#include <memory>
#include <QFileDialog>
#include <QFrame>
#include <QHeaderView>
#include <QInputDialog>
#include <QPainterPath>

static QString adjustColor(const QString &hex, double factor) {
    QColor c(hex);
    if (!c.isValid()) return hex;
    int r = qBound(0, c.red()   + static_cast<int>(c.red()   * factor), 255);
    int g = qBound(0, c.green() + static_cast<int>(c.green() * factor), 255);
    int b = qBound(0, c.blue()  + static_cast<int>(c.blue()  * factor), 255);
    return QColor(r, g, b).name();
}
#include <QListWidget>
#include <QFileInfo>
#include <QListWidgetItem>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QProcess>
#include <QScreen>
#include <QScrollArea>
#include <QSvgRenderer>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>

MainWindow::MainWindow(SignatureDatabase &db, QWidget *parent)
    : QMainWindow(parent), ui(new Ui::MainWindow), signatureDb(db) {
  ui->setupUi(this);

  setWindowIcon(QIcon(":/icons/app.svg"));

  // ── Notification bell in pageStack header ──
  {
    auto *mainLay = ui->mainLayout;
    mainLay->removeWidget(ui->pageStack);

    auto *contentCol = new QWidget();
    contentCol->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    auto *colLay = new QVBoxLayout(contentCol);
    colLay->setContentsMargins(0, 0, 0, 0);
    colLay->setSpacing(0);

    // Top bar (bell only, right-aligned)
    auto *topBar = new QWidget();
    topBar->setFixedHeight(36);
    topBar->setStyleSheet("background: transparent;");
    auto *topLay = new QHBoxLayout(topBar);
    topLay->setContentsMargins(0, 0, 12, 0);

    topLay->addStretch();

    m_notifBell = new QPushButton();
    m_notifBell->setFixedSize(28, 28);
    m_notifBell->setCursor(Qt::PointingHandCursor);
    m_notifBell->setToolTip(tr("Notifications"));
    // Paint bell icon
    {
      QPixmap bellPm(28, 28);
      bellPm.fill(Qt::transparent);
      QPainter bp(&bellPm);
      bp.setRenderHint(QPainter::Antialiasing);
      QColor bellColor(ThemeManager::instance().color("text_secondary"));
      bp.setPen(QPen(bellColor, 1.5));
      bp.setBrush(Qt::NoBrush);
      // Bell body
      QPainterPath bellPath;
      bellPath.moveTo(10, 22);
      bellPath.cubicTo(10, 25, 18, 25, 18, 22);
      bellPath.moveTo(14, 5);
      bellPath.lineTo(14, 6);
      bp.drawPath(bellPath);
      bp.drawArc(7, 7, 14, 12, -240 * 16, 300 * 16);
      bp.drawEllipse(QPointF(14, 5), 2, 2);
      bp.end();
      m_notifBell->setIcon(QIcon(bellPm));
      m_notifBell->setIconSize(QSize(20, 20));
    }
    m_notifBell->setStyleSheet(
        QString("QPushButton { background: transparent; border: none; border-radius: 14px; }"
                "QPushButton:hover { background: %1; }")
            .arg(adjustColor(ThemeManager::instance().color("border"), 0.3)));
    topLay->addWidget(m_notifBell);

    // Badge label (unread count)
    m_notifBadge = new QLabel(m_notifBell);
    m_notifBadge->setFixedSize(16, 16);
    m_notifBadge->setAlignment(Qt::AlignCenter);
    m_notifBadge->setStyleSheet(
        QString("QLabel { background: %1; color: white; border-radius: 8px; "
                "font-size: 9px; font-weight: bold; }")
            .arg(ThemeManager::instance().color("danger")));
    m_notifBadge->setText("0");
    m_notifBadge->move(14, -2);
    m_notifBadge->setVisible(false);

    colLay->addWidget(topBar);
    colLay->addWidget(ui->pageStack, 1);
    mainLay->addWidget(contentCol, 1);

    // ── Notification popup ──
    m_notifPopup = new QFrame(m_notifBell);
    m_notifPopup->setWindowFlags(Qt::Popup);
    m_notifPopup->setFixedSize(380, 400);
    m_notifPopup->setStyleSheet(
        QString("QFrame { background: %1; border: 1px solid %2; border-radius: 8px; }")
            .arg(adjustColor(ThemeManager::instance().color("bg_secondary"), 0.15),
                 ThemeManager::instance().color("border")));
    auto *popupLay = new QVBoxLayout(m_notifPopup);
    popupLay->setContentsMargins(8, 8, 8, 8);
    popupLay->setSpacing(4);

    // Header row
    auto *popupHeader = new QWidget();
    auto *phLay = new QHBoxLayout(popupHeader);
    phLay->setContentsMargins(4, 2, 4, 2);
    auto *phTitle = new QLabel(tr("Notifications"));
    phTitle->setStyleSheet(
        QString("font-size: 13px; font-weight: 700; color: %1; background: transparent;")
            .arg(ThemeManager::instance().color("text_primary")));
    phLay->addWidget(phTitle);
    phLay->addStretch();
    auto *clearBtn = new QPushButton(tr("Clear All"));
    clearBtn->setStyleSheet(
        QString("QPushButton { background: transparent; color: %1; border: none; "
                "font-size: 11px; padding: 2px 8px; }"
                "QPushButton:hover { color: %2; }")
            .arg(ThemeManager::instance().color("text_muted"),
                 ThemeManager::instance().color("text_primary")));
    connect(clearBtn, &QPushButton::clicked, this, [this]() {
      clearNotifs();
    });
    phLay->addWidget(clearBtn);
    popupLay->addWidget(popupHeader);

    // Scrollable notification list
    auto *scrollArea = new QScrollArea();
    scrollArea->setFrameShape(QFrame::NoFrame);
    scrollArea->setWidgetResizable(true);
    auto *scrollContent = new QWidget();
    scrollContent->setStyleSheet("background: transparent;");
    m_notifList = new QVBoxLayout(scrollContent);
    m_notifList->setContentsMargins(0, 0, 0, 0);
    m_notifList->setSpacing(4);
    m_notifList->addStretch();
    scrollArea->setWidget(scrollContent);
    popupLay->addWidget(scrollArea, 1);

    // Empty state
    auto *emptyLbl = new QLabel(tr("No notifications."));
    emptyLbl->setObjectName("notifEmptyLabel");
    emptyLbl->setAlignment(Qt::AlignCenter);
    emptyLbl->setStyleSheet(
        QString("font-size: 12px; color: %1; background: transparent; padding: 40px;")
            .arg(ThemeManager::instance().color("text_muted")));
    m_notifList->insertWidget(0, emptyLbl);

    // Toggle popup on bell click
    connect(m_notifBell, &QPushButton::clicked, this, [this]() {
      // Position popup below bell
      QPoint btnPos = m_notifBell->mapToGlobal(QPoint(0, m_notifBell->height()));
      m_notifPopup->move(btnPos.x() - m_notifPopup->width() + m_notifBell->width(), btnPos.y());
      m_notifPopup->show();
    });
  }

  // Set proportional size and center window
  QScreen *screen = QGuiApplication::primaryScreen();
  if (screen) {
    QRect screenGeometry = screen->availableGeometry();
    int width = screenGeometry.width() * 0.75;
    int height = screenGeometry.height() * 0.75;
    resize(width, height);

    // Center
    int x = (screenGeometry.width() - width) / 2;
    int y = (screenGeometry.height() - height) / 2;
    move(screenGeometry.topLeft() + QPoint(x, y));
  }

  // Use singleton for all update operations
  updateManager = &UpdateManager::instance();

  // Initialize history database
  if (!ScanHistoryManager::instance().initialize()) {
    // Log error?
  }

  // Apply system-detected theme
  ThemeManager::instance().applyTheme();
  auto &tm = ThemeManager::instance();
  auto C = [&](const QString &k) { return tm.color(k); };

  // Sidebar app name
  if (ui->logoLabel) {
    ui->logoLabel->setText("ENTROPY AV");
    ui->logoLabel->setStyleSheet(
        QString("font-size: 16px; font-weight: 900; letter-spacing: 2px; "
                "color: %1; background: transparent; padding: 12px 15px;")
            .arg(tm.color("accent")));
  }

  // Create Pages
  dashboardPage = new DashboardPage(this);
  scanDashboardPage = new ScanDashboardPage(this);
  scannerPage = new ScannerPage(this);
  protectionPage = new ProtectionPage(this);
  toolsPage = new ToolsPage(this);
  networkPage = new NetworkPage(this);
  settingsPage = new SettingsPage(signatureDb, updateManager, this);
  aboutPage = new AboutPage(this);
  sandboxPage = new SandboxPage(this);

  // Connect shield click to toggle real-time protection
  connect(dashboardPage, &DashboardPage::requestFix, this, [this]() {
    bool current = SettingsManager::instance().getRealTimeProtectionEnabled();
    SettingsManager::instance().setAutoScanEnabled(!current);
    SettingsManager::instance().setRealTimeProtectionEnabled(!current);
    dashboardPage->setProtectionStatus(!current);
    updateStatusUI();
    addLog(!current ? tr("Real-time protection ENABLED.")
                    : tr("Real-time protection DISABLED."));
  });

  connect(dashboardPage, &DashboardPage::requestQuickScan, this, [this]() {
    ui->sidebarList->setCurrentRow(1);
    ui->pageStack->setCurrentWidget(scanDashboardPage);
    addLog(tr("Quick scan requested from Dashboard."));
  });

  connect(dashboardPage, &DashboardPage::requestUpdateDB, this, [this]() {
    if (updateManager)
      updateManager->checkAndUpdate(false);
    addLog(tr("Database update requested from Dashboard."));
  });

  connect(dashboardPage, &DashboardPage::requestShowExtHelp, this, [this](const QString &browser) {
    toolsPage->showBrowserInstructions(browser);
  });

  // History Page (Refactored with Tabs)
  historyPage = new QWidget();
  QVBoxLayout *histLayout = new QVBoxLayout(historyPage);
  histLayout->setContentsMargins(20, 20, 20, 20);

  QHBoxLayout *headerLayout = new QHBoxLayout();
  QLabel *histTitle = new QLabel(tr("Activity & Security Logs"), this);
  histTitle->setStyleSheet("font-size: 18px; font-weight: bold; color: white;");
  headerLayout->addWidget(histTitle);
  headerLayout->addStretch();

  QPushButton *clearBtn = new QPushButton(tr("Clear Tab"), this);
  clearBtn->setObjectName("dangerBtn");
  headerLayout->addWidget(clearBtn);
  histLayout->addLayout(headerLayout);

  QTabWidget *logTabs = new QTabWidget(this);
  logTabs->setObjectName("logTabs");

  auto createLogList = [&](const QString &name) {
    QListWidget *list = new QListWidget();
    list->setObjectName(name);
    list->setStyleSheet(QString("background-color: transparent; border: none; "
                                "color: %1; font-family: monospace; font-size: 12px;")
                            .arg(C("text_primary")));
    return list;
  };

  QListWidget *genLog = createLogList("genLog");
  QListWidget *scanLog = createLogList("scanLog");

  // Threats tab: database-backed table
  QWidget *threatTab = new QWidget();
  QVBoxLayout *threatLayout = new QVBoxLayout(threatTab);
  threatLayout->setContentsMargins(0, 0, 0, 0);

  QTableWidget *threatTable = new QTableWidget(0, 4);
  threatTable->setObjectName("threatTable");
  threatTable->setHorizontalHeaderLabels(
      {tr("Date"), tr("Threat Name"), tr("File"), tr("Action")});
  threatTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
  threatTable->setSelectionBehavior(QAbstractItemView::SelectRows);
  threatTable->setEditTriggers(QAbstractItemView::NoEditTriggers);

  auto loadThreats = [threatTable]() {
    auto threats = ScanHistoryManager::instance().getRecentThreats(30);
    threatTable->setRowCount(0);
    for (const auto &t : threats) {
      int row = threatTable->rowCount();
      threatTable->insertRow(row);
      threatTable->setItem(row, 0,
          new QTableWidgetItem(t.timestamp.toString("yyyy-MM-dd HH:mm")));
      threatTable->setItem(row, 1, new QTableWidgetItem(t.virusName));
      threatTable->setItem(row, 2, new QTableWidgetItem(t.filePath));
      threatTable->setItem(row, 3, new QTableWidgetItem(t.action));
    }
  };
  loadThreats();

  connect(&ScanHistoryManager::instance(), &ScanHistoryManager::historyChanged,
          threatTable, loadThreats);

  threatLayout->addWidget(threatTable);

  QPushButton *clearThreatBtn = new QPushButton(tr("Clear History"));
  clearThreatBtn->setObjectName("dangerBtn");
  connect(clearThreatBtn, &QPushButton::clicked, this, [this]() {
    if (StyledDialog::question(this, tr("Confirm"),
            tr("Are you sure you want to clear all threat history?"))) {
      ScanHistoryManager::instance().clearAllHistory();
    }
  });
  threatLayout->addWidget(clearThreatBtn);

  logTabs->addTab(genLog, tr("General"));
  logTabs->addTab(scanLog, tr("Scans"));
  logTabs->addTab(threatTab, tr("Threats"));
  histLayout->addWidget(logTabs);

  connect(clearBtn, &QPushButton::clicked, this, [logTabs]() {
    QListWidget *current =
        qobject_cast<QListWidget *>(logTabs->currentWidget());
    if (current)
      current->clear();
  });

  // Double-click on genLog → show detail
  connect(genLog, &QListWidget::itemDoubleClicked, this,
          [this](QListWidgetItem *item) {
            if (!item) return;
            QVariantMap m = item->data(Qt::UserRole).toMap();
            QVector<QPair<QString, QString>> fields;
            QString msg = m.value("message").toString();
            QString cat = m.value("category").toString();
            fields.append({tr("Message"), msg});
            if (!cat.isEmpty())
              fields.append({tr("Category"), cat});
            fields.append(
                {tr("Time"),
                 m.value("fullTime").toString()});
            if (m.contains("details"))
              fields.append(
                  {tr("Details"), m.value("details").toString()});
            DetailDialog dlg(tr("Log Details"), fields, this);
            dlg.exec();
          });

  // Double-click on scanLog → show detail
  connect(scanLog, &QListWidget::itemDoubleClicked, this,
          [this](QListWidgetItem *item) {
            if (!item) return;
            QVariantMap m = item->data(Qt::UserRole).toMap();
            QVector<QPair<QString, QString>> fields;
            QString type = m.value("type").toString();
            if (type == "process") {
              fields.append({tr("Event"), tr("Process Scan")});
              fields.append({tr("Process"), m.value("path").toString()});
              fields.append({tr("PID"), m.value("pid").toString()});
              fields.append(
                  {tr("Status"),
                   m.value("isClean").toBool() ? tr("Clean")
                                               : tr("Threat")});
              fields.append({tr("Threat Name"),
                             m.value("threatName").toString()});
              fields.append(
                  {tr("Source"), m.value("source").toString()});
            } else if (type == "scan_summary") {
              fields.append({tr("Event"), tr("Scan Summary")});
              fields.append(
                  {tr("Files Scanned"),
                   m.value("filesScanned").toString()});
              fields.append(
                  {tr("Threats Found"),
                   m.value("threatsFound").toString()});
              fields.append(
                  {tr("Duration"), m.value("duration").toString()});
            } else {
              fields.append({tr("Message"), item->text()});
            }
            fields.append(
                {tr("Time"), m.value("fullTime").toString()});
            DetailDialog dlg(tr("Scan Log Details"), fields, this);
            dlg.exec();
          });

  // Double-click on threatTable → show detail
  connect(threatTable, &QTableWidget::cellDoubleClicked, this,
          [this, threatTable](int row, int) {
            if (row < 0) return;
            auto *dateItem = threatTable->item(row, 0);
            auto *nameItem = threatTable->item(row, 1);
            auto *pathItem = threatTable->item(row, 2);
            auto *actionItem = threatTable->item(row, 3);
            if (!nameItem) return;
            QVector<QPair<QString, QString>> fields = {
                {tr("Threat Name"), nameItem->text()},
                {tr("File Path"), pathItem ? pathItem->text() : QString()},
                {tr("Date"), dateItem ? dateItem->text() : QString()},
                {tr("Action"), actionItem ? actionItem->text() : QString()}};
            DetailDialog dlg(tr("Threat Details"), fields, this);
            dlg.exec();
          });

  // Threat Events tab: chronological threat log with metadata
  QListWidget *threatLog = createLogList("threatLog");
  logTabs->addTab(threatLog, tr("Threat Events"));

  // Context menu: Mark as Safe for process entries
  auto addProcessContextMenu = [this](QListWidget *list) {
    list->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(list, &QListWidget::customContextMenuRequested, this, [this, list](const QPoint &pos) {
      auto *item = list->itemAt(pos);
      if (!item) return;
      QVariantMap m = item->data(Qt::UserRole).toMap();
      QString processPath = m.value("path").toString();
      QString processName = m.value("processName").toString();
      int pid = m.value("pid").toInt();
      if (processPath.isEmpty() && pid <= 0) return;
      if (processName.isEmpty())
        processName = QFileInfo(processPath).fileName();
      if (processName.isEmpty()) return;

      QMenu menu(list);
      QAction *markSafe = menu.addAction(tr("Mark '%1' as Safe Process").arg(processName));
      connect(markSafe, &QAction::triggered, this, [processName]() {
        NetworkMonitor::instance().whitelistProcess(processName);
        NetworkMonitor::instance().clearAlertsForProcess(processName);
      });
      menu.exec(list->mapToGlobal(pos));
    });
  };
  addProcessContextMenu(genLog);
  addProcessContextMenu(scanLog);
  addProcessContextMenu(threatLog);

  connect(threatLog, &QListWidget::itemDoubleClicked, this,
          [this](QListWidgetItem *item) {
            if (!item) return;
            QVariantMap m = item->data(Qt::UserRole).toMap();
            QVector<QPair<QString, QString>> fields;
            QString type = m.value("type").toString();
            fields.append({tr("Event"), type == "heuristic" ? tr("Heuristic Threat")
                           : type == "signature" ? tr("Signature Threat")
                           : type == "process" ? tr("Process Threat")
                           : tr("Threat")});
            fields.append({tr("Threat Name"), m.value("threatName").toString()});
            fields.append({tr("File Path"), m.value("path").toString()});
            fields.append({tr("Source"), m.value("source").toString()});
            if (m.contains("pid") && m.value("pid").toInt() > 0)
              fields.append({tr("PID"), m.value("pid").toString()});
            fields.append({tr("Time"), m.value("fullTime").toString()});
            DetailDialog dlg(tr("Threat Event Details"), fields, this);
            dlg.exec();
          });

  QPushButton *exportBtn = new QPushButton(tr("Export Current Logs"), this);
  connect(exportBtn, &QPushButton::clicked, this, [this, logTabs]() {
    QListWidget *current =
        qobject_cast<QListWidget *>(logTabs->currentWidget());
    if (!current)
      return;

    QString fileName = QFileDialog::getSaveFileName(
        this, tr("Export Logs"), "", tr("Text Files (*.txt);;All Files (*)"));
    if (!fileName.isEmpty()) {
      QFile file(fileName);
      if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QTextStream out(&file);
        for (int i = 0; i < current->count(); ++i) {
          out << current->item(i)->text() << "\n";
        }
        file.close();
        StyledDialog::information(this, tr("Success"),
                                  tr("Logs exported successfully."));
      }
    }
  });
  histLayout->addWidget(exportBtn);

  // Add pages to stack (order must match sidebar indices)
  ui->pageStack->addWidget(dashboardPage);      // 0
  ui->pageStack->addWidget(scanDashboardPage);  // 1
  ui->pageStack->addWidget(scannerPage);        // 2
  ui->pageStack->addWidget(protectionPage);     // 3
  ui->pageStack->addWidget(toolsPage);          // 4
  ui->pageStack->addWidget(networkPage);        // 5
  ui->pageStack->addWidget(sandboxPage);        // 6
  ui->pageStack->addWidget(historyPage);        // 7
  ui->pageStack->addWidget(settingsPage);       // 8
  ui->pageStack->addWidget(aboutPage);          // 9

  // Setup sidebar items with translations
  auto setSidebar = [&](int idx, const QString &text, const QString &iconPath) {
    auto *item = ui->sidebarList->item(idx);
    if (!item)
      return;
    item->setText(tr(qPrintable(text)));
    QSvgRenderer rdr(iconPath);
    QPixmap pm(20, 20);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    rdr.render(&p);
    p.end();
    item->setIcon(QIcon(pm));
    m_sidebarIconPaths[idx] = iconPath;
  };

  if (ui->sidebarList->count() >= 10) {
    setSidebar(0, "Dashboard",               ":/icons/home.svg");
    setSidebar(1, "Scan Dashboard",          ":/icons/activity.svg");
    setSidebar(2, "Scanner",                 ":/icons/scan.svg");
    setSidebar(3, "Protection",              ":/icons/shield.svg");
    setSidebar(4, "Tools",                   ":/icons/tools.svg");
    setSidebar(5, "Network",                 ":/icons/globe.svg");
    setSidebar(6, "Sandbox",                 ":/icons/sandbox.svg");
    setSidebar(7, "Logs",                    ":/icons/logs.svg");
    setSidebar(8, "Settings",                ":/icons/gear.svg");
    setSidebar(9, "About",                   ":/icons/info.svg");
  }

  setupConnections();

  ui->sidebarList->setCurrentRow(0); // Default to Dashboard
  ui->pageStack->setCurrentWidget(dashboardPage); // Ensure Dashboard is current

  // Initial updates
  updateStatusUI();

  // Defer initial dashboard build + animation until window is shown/layout is final
  QTimer::singleShot(200, [this]() {
    dashboardPage->updateStats();
    animatePageEntrance(dashboardPage);
    checkSystemHealth();
  });
}

MainWindow::~MainWindow() { delete ui; }

void MainWindow::setupConnections() {
  connect(ui->sidebarList, &QListWidget::currentRowChanged, this,
          &MainWindow::onSidebarItemClicked);

  // Settings Synchronization
  connect(&SettingsManager::instance(), &SettingsManager::settingsChanged, this,
          [this]() {
            updateStatusUI();
          });

  // Update Manager
  connect(updateManager, &UpdateManager::updateStarted, this, [this]() {
    priorSignatureCount = signatureDb.signatureCount();

    if (m_silentUpdate) {
      addLog(tr("🔄 Auto-update: downloading latest database..."));
      statusBar()->showMessage(tr("🔄 Auto-update in progress..."), 5000);
      return;
    }

    if (progressDialog)
      delete progressDialog;
    progressDialog = new QProgressDialog(tr("Downloading update..."),
                                         tr("Cancel"), 0, 100, this);
    progressDialog->setWindowModality(Qt::WindowModal);
    progressDialog->setWindowTitle(tr("Updating Database"));
    progressDialog->setMinimumDuration(0);
    progressDialog->setAutoClose(false);
    progressDialog->setAutoReset(false);
    progressDialog->setValue(0);
    progressDialog->show();
  });

  connect(updateManager, &UpdateManager::progress, this,
          [this](qint64 received, qint64 total) {
            if (m_silentUpdate) return;
            if (progressDialog && total > 0) {
              int percent = static_cast<int>((received * 100) / total);
              progressDialog->setValue(percent);
              QString sizeStr = QString("%1 / %2 MB")
                                    .arg(received / (1024 * 1024))
                                    .arg(total / (1024 * 1024));
              progressDialog->setLabelText(
                  tr("Downloading... %1").arg(sizeStr));

              if (percent >= 100) {
                progressDialog->setLabelText(tr("Processing database..."));
              }
            }
          });

  connect(updateManager, &UpdateManager::updateFinished, this,
          [this](bool success, QString msg) {
            bool wasSilent = m_silentUpdate;

            addLog(msg);

            if (wasSilent) {
              if (success) {
                QString dbLoc = QStandardPaths::writableLocation(
                                    QStandardPaths::AppDataLocation) +
                                "/db";
                signatureDb.loadFromDir(dbLoc);
                onDatabaseChanged();
                statusBar()->showMessage(tr("✅ Auto-update complete"), 5000);
              } else {
                statusBar()->showMessage(tr("❌ Auto-update failed"), 5000);
              }
              if (progressDialog) {
                progressDialog->close();
                delete progressDialog;
                progressDialog = nullptr;
              }
              if (trayWrapper) {
                trayWrapper->showMessage(
                    success ? tr("Auto-Update Successful") : tr("Auto-Update Failed"),
                    msg,
                    success ? QSystemTrayIcon::Information
                            : QSystemTrayIcon::Warning);
              }
              return;
            }

            if (progressDialog) {
              progressDialog->setValue(100);
              progressDialog->close();
              delete progressDialog;
              progressDialog = nullptr;
            }

            if (trayWrapper) {
              trayWrapper->showMessage(
                  success ? tr("Update Successful") : tr("Update Failed"),
                  msg,
                  success ? QSystemTrayIcon::Information
                          : QSystemTrayIcon::Warning);
            }

            if (success) {
              // Reload signatures
              QString dbLoc = QStandardPaths::writableLocation(
                                  QStandardPaths::AppDataLocation) +
                              "/db";
              signatureDb.loadFromDir(dbLoc);

              updateStatusUI();
              int localCount = signatureDb.signatureCount();
              int cloudCount = CloudSignatureManager::instance().count();
              int totalCount = localCount + cloudCount;
              int diff = localCount - priorSignatureCount;
              QString finalMsg = msg;
              finalMsg += tr("\n\nDatabase location:\n%1").arg(dbLoc);

              finalMsg += tr("\n\n📊 Signature Overview:\n"
                             "  • Local ClamAV:  %1\n"
                             "  • Cloud hashes:  %2\n"
                             "  • Total:         %3")
                              .arg(localCount).arg(cloudCount).arg(totalCount);

              if (diff > 0) {
                finalMsg += tr("\n\n✅ +%1 new signatures added").arg(diff);
              } else {
                finalMsg += tr("\n\nℹ️ Database is up to date.");
              }

              addLog(tr("Update complete — %1 local + %2 cloud = %3 total signatures")
                         .arg(localCount).arg(cloudCount).arg(totalCount));
              addNotification(tr("Database Updated"),
                  tr("%1 signatures (%2 local + %3 cloud)")
                      .arg(totalCount).arg(localCount).arg(cloudCount),
                  "update");

              // Update dashboard and about page with new signature count
              onDatabaseChanged();

              StyledDialog::information(this, tr("Update Successful"), finalMsg);
            } else {
              StyledDialog::warning(this, tr("Update Failed"), msg);
            }
          });

  connect(settingsPage, &SettingsPage::updateRequested, this, [this]() {
    // Manual check
    m_silentUpdate = false;
    addLog(tr("Checking for updates..."));
    updateManager->updateFromOnline(
        SettingsManager::instance().getUpdateServerUrl());
  });

  connect(settingsPage, &SettingsPage::manualCheckRequested, this, [this]() {
    m_silentUpdate = false;
    UpdateManager::instance().checkAndUpdate(false);
  });

  // Scanner Page Signals
  connect(scannerPage, &ScannerPage::requestScan, this,
          [this](int type, const QString &path) {
            m_currentScanType = type;
            scanDashboardPage->addScanToQueue(type, path);
            emit scanRequested(type, path);
          });
  connect(scannerPage, &ScannerPage::requestCancelScan, this,
          [this]() { emit cancelScanRequested(); });
  connect(scannerPage, &ScannerPage::requestPauseScan, this,
          [this]() { emit pauseScanRequested(); });
  connect(scannerPage, &ScannerPage::requestResumeScan, this,
          [this]() { emit resumeScanRequested(); });

  // Connect Scanner signals (indirectly via logic or however it handles it)
  // Actually Scanner is created in Logic... wait, MainWindow doesn't own
  // Scanner directly? Ah, MainWindow CONSTRUCTOR takes SignatureDatabase. The
  // Scanner is likely instantiated elsewhere? Checking MainWindow.hpp... it
  // doesn't have Scanner member? Re-reading code: MainWindow doesn't
  // instantiate Scanner? Wait, I saw Scanner.cpp code. Where is it used? Ah,
  // MainWindow emits scanRequested. "Logic" class probably connects them. I
  // need to find where Scanner is instantiated and connected to MainWindow. BUT
  // I see onScannerVirusFound slots in MainWindow. So something connects
  // scanner signal to MainWindow slot. Let me search for where that connection
  // happens. It's likely in main.cpp or a Controller class. I will just update
  // the slots here. If connection is signature-based/old style it might break
  // but with new style it's fine. If connection is in main.cpp, I need to
  // update it too. But wait, setupConnections in MainWindow connects internal
  // widgets. I should check main.cpp or similar. For now I update the slots.

  // Scan Dashboard Page
  connect(scanDashboardPage, &ScanDashboardPage::requestScan, this,
          [this](int type, const QString &path) {
            m_currentScanType = type;
            scanDashboardPage->addScanToQueue(type, path);
            emit scanRequested(type, path);
          });
  connect(scanDashboardPage, &ScanDashboardPage::requestCancelScan, this,
          [this]() { emit cancelScanRequested(); });

  // Scan progress → ScanDashboardPage
  // These are also forwarded to ScannerPage in onScanStarted/onScanProgress/onScanComplete
  // The ScanDashboardPage tracks its own state via these calls
  // (connected from Scanner signals via main.cpp to MainWindow slots)

  // Tools Page Signals
  connect(toolsPage, &ToolsPage::quarantineClicked, this,
          &MainWindow::onQuarantineClicked);
  connect(toolsPage, &ToolsPage::whitelistClicked, this,
          &MainWindow::onWhitelistClicked);
  connect(toolsPage, &ToolsPage::repairDriveClicked, this,
          &MainWindow::onRepairDriveClicked);

  // Theme change → reload page styles
  connect(&ThemeManager::instance(), &ThemeManager::themeChanged,
          dashboardPage, &DashboardPage::reloadTheme);
  connect(&ThemeManager::instance(), &ThemeManager::themeChanged,
          scanDashboardPage, &ScanDashboardPage::reloadTheme);
  connect(&ThemeManager::instance(), &ThemeManager::themeChanged,
          toolsPage, &ToolsPage::reloadTheme);
  connect(&ThemeManager::instance(), &ThemeManager::themeChanged,
          networkPage, &NetworkPage::reloadTheme);

  // ── Sidebar badges ──
  connect(&NetworkMonitor::instance(), &NetworkMonitor::anomalyDetected,
          this, [this](const AnomalyAlert &alert) {
    setSidebarBadge(5, true);
    QString typeStr;
    switch (alert.type) {
    case AnomalyAlert::UnexpectedProcess:       typeStr = tr("Unknown Process"); break;
    case AnomalyAlert::UnknownRemoteIp:         typeStr = tr("New Remote IP"); break;
    case AnomalyAlert::ExcessiveConnections:    typeStr = tr("Excessive Connections"); break;
    case AnomalyAlert::SuspiciousPort:          typeStr = tr("Suspicious Port"); break;
    case AnomalyAlert::CloudVerifiedMalicious:  typeStr = tr("VERIFIED MALICIOUS"); break;
    }
    QString notifType = alert.type == AnomalyAlert::CloudVerifiedMalicious ? "anomaly_malicious" : "anomaly";
    addNotification(typeStr, alert.description, notifType, alert.processName);
  });
  connect(&NetworkMonitor::instance(), &NetworkMonitor::anomaliesCleared,
          this, [this]() {
    setSidebarBadge(5, false);
  });

  // Scan in progress badge
  connect(this, &MainWindow::scanRequested, this, [this](int, const QString &) {
    setSidebarBadge(1, true);
  });
  // Reset scan badge on various end conditions (they all disconnect the scan)
  // We handle it in onScanComplete and onScanCancelled

  // Protection off badge
  auto updateProtectionBadge = [this]() {
    bool rt = SettingsManager::instance().getRealTimeProtectionEnabled();
    setSidebarBadge(3, !rt);
  };
  updateProtectionBadge();
  connect(&SettingsManager::instance(), &SettingsManager::settingsChanged,
          this, updateProtectionBadge);

  // Quarantine badge
  auto updateQuarantineBadge = [this]() {
    QString dataDir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    QDir qDir(dataDir + "/Quarantine");
    if (!qDir.exists()) { setSidebarBadge(4, false); return; }
    QStringList entries = qDir.entryList(QDir::Files | QDir::NoDotAndDotDot);
    setSidebarBadge(4, entries.size() > 0);
  };
  updateQuarantineBadge();
}

static QPixmap renderSidebarPixmap(const QString &iconPath, bool showBadge = false,
                                   int alpha = 255) {
  QSvgRenderer rdr(iconPath);
  QPixmap pm(26, 26);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  p.setRenderHint(QPainter::Antialiasing);
  rdr.render(&p, QRect(1, 0, 22, 22));
  if (showBadge) {
    int diam = 10, x = 26 - diam - 1, y = 0;
    QColor bg("#e74c3c");
    bg.setAlpha(alpha);
    p.setBrush(bg);
    p.setPen(QPen(QColor(255, 255, 255, alpha), 1.5));
    p.drawRoundedRect(x, y, diam, diam, diam / 3, diam / 3);
  }
  p.end();
  return pm;
}

void MainWindow::setSidebarBadge(int index, bool show) {
  auto *item = ui->sidebarList->item(index);
  if (!item) return;
  QString iconPath = m_sidebarIconPaths.value(index);
  if (iconPath.isEmpty()) return;

  if (show)
    m_sidebarBadges.insert(index);
  else
    m_sidebarBadges.remove(index);

  item->setIcon(QIcon(renderSidebarPixmap(iconPath, show)));

  // Start/stop pulse timer (alpha fade instead of size change)
  if (!m_sidebarBadges.isEmpty()) {
    if (!m_badgePulseTimer) {
      m_badgePulseTimer = new QTimer(this);
      m_badgePulseTimer->setInterval(700);
      connect(m_badgePulseTimer, &QTimer::timeout, this, [this]() {
        static bool dim = false;
        dim = !dim;
        int alpha = dim ? 160 : 255;
        for (int idx : m_sidebarBadges) {
          auto *it = ui->sidebarList->item(idx);
          if (!it) continue;
          QString path = m_sidebarIconPaths.value(idx);
          if (path.isEmpty()) continue;
          it->setIcon(QIcon(renderSidebarPixmap(path, true, alpha)));
        }
      });
    }
    m_badgePulseTimer->start();
  } else if (m_badgePulseTimer) {
    m_badgePulseTimer->stop();
  }
}

void MainWindow::setSidebarIcon(int index, const QString &iconPath) {
  m_sidebarIconPaths[index] = iconPath;
}

void MainWindow::updateNotifBadge() {
  if (m_notifBadge) {
    m_notifBadge->setText(QString::number(m_unreadCount));
    m_notifBadge->setVisible(m_unreadCount > 0);
  }
}

void MainWindow::addNotification(const QString &title, const QString &desc,
                                  const QString &type, const QString &actionData) {
  // Remove empty state label
  auto *emptyLbl = m_notifPopup->findChild<QLabel *>("notifEmptyLabel");
  if (emptyLbl) {
    m_notifList->removeWidget(emptyLbl);
    emptyLbl->deleteLater();
  }

  auto &tm = ThemeManager::instance();
  auto *item = new QFrame();
  item->setObjectName("notifItem");
  item->setStyleSheet(
      QString("QFrame#notifItem { background: %1; border-radius: 6px; }"
              "QFrame#notifItem:hover { background: %2; }")
          .arg(adjustColor(tm.color("bg_secondary"), 0.1),
               adjustColor(tm.color("bg_secondary"), 0.25)));
  auto *lay = new QVBoxLayout(item);
  lay->setContentsMargins(10, 6, 10, 6);
  lay->setSpacing(2);

  // Title row
  auto *titleRow = new QWidget();
  auto *tl = new QHBoxLayout(titleRow);
  tl->setContentsMargins(0, 0, 0, 0);

  QString color = type == "threat" || type == "anomaly_malicious"
      ? tm.color("danger")
      : type == "anomaly" ? tm.color("warning")
      : type == "update" ? tm.color("success")
      : tm.color("text_secondary");

  auto *iconLbl = new QLabel(QString("<span style='color:%1;font-size:11px;'>●</span>").arg(color));
  iconLbl->setTextFormat(Qt::RichText);
  iconLbl->setStyleSheet("background: transparent;");
  tl->addWidget(iconLbl);
  tl->addSpacing(6);

  auto *titleLbl = new QLabel(title);
  titleLbl->setStyleSheet(
      QString("font-size: 12px; font-weight: 600; color: %1; background: transparent;")
          .arg(tm.color("text_primary")));
  tl->addWidget(titleLbl, 1);

  auto *timeLbl = new QLabel(QDateTime::currentDateTime().toString("HH:mm"));
  timeLbl->setStyleSheet(
      QString("font-size: 10px; color: %1; background: transparent;")
          .arg(tm.color("text_muted")));
  tl->addWidget(timeLbl);

  lay->addWidget(titleRow);

  // Description
  auto *descLbl = new QLabel(desc);
  descLbl->setWordWrap(true);
  descLbl->setStyleSheet(
      QString("font-size: 11px; color: %1; background: transparent; padding-left: 16px;")
          .arg(tm.color("text_secondary")));
  lay->addWidget(descLbl);

  // Action buttons
  if (!actionData.isEmpty()) {
    auto *btnRow = new QWidget();
    auto *bl = new QHBoxLayout(btnRow);
    bl->setContentsMargins(16, 2, 0, 0);
    bl->setSpacing(6);

    if (type.startsWith("anomaly") && !type.endsWith("malicious")) {
      auto *safeBtn = new QPushButton(tr("Mark Safe"));
      safeBtn->setFixedHeight(22);
      safeBtn->setStyleSheet(
          QString("QPushButton { background: transparent; color: %1; border: 1px solid %1; "
                  "border-radius: 4px; padding: 2px 10px; font-size: 10px; }"
                  "QPushButton:hover { background: %2; }")
              .arg(tm.color("success"), adjustColor(tm.color("success"), 0.85)));
      connect(safeBtn, &QPushButton::clicked, this, [this, actionData, item]() {
        NetworkMonitor::instance().whitelistProcess(actionData);
        NetworkMonitor::instance().clearAlertsForProcess(actionData);
        item->deleteLater();
        m_unreadCount = qMax(0, m_unreadCount - 1);
        updateNotifBadge();
      });
      bl->addWidget(safeBtn);
    }

    auto *dismissBtn = new QPushButton(tr("Dismiss"));
    dismissBtn->setFixedHeight(22);
    dismissBtn->setStyleSheet(
        QString("QPushButton { background: transparent; color: %1; border: none; "
                "border-radius: 4px; padding: 2px 10px; font-size: 10px; }"
                "QPushButton:hover { color: %2; }")
            .arg(tm.color("text_muted"), tm.color("text_primary")));
    connect(dismissBtn, &QPushButton::clicked, this, [item]() {
      item->deleteLater();
    });
    bl->addWidget(dismissBtn);
    bl->addStretch();
    lay->addWidget(btnRow);
  }

  // Insert at top (before stretch)
  m_notifList->insertWidget(m_notifList->count() - 1, item);

  m_unreadCount++;
  updateNotifBadge();

  // Auto-show the popup when a notification arrives
  QPoint btnPos = m_notifBell->mapToGlobal(QPoint(0, m_notifBell->height()));
  m_notifPopup->move(btnPos.x() - m_notifPopup->width() + m_notifBell->width(), btnPos.y());
  m_notifPopup->show();
}

void MainWindow::clearNotifs() {
  // Remove all notification items
  for (int i = m_notifList->count() - 1; i >= 0; --i) {
    auto *w = m_notifList->itemAt(i)->widget();
    if (w && w->objectName() == "notifItem") {
      m_notifList->removeWidget(w);
      w->deleteLater();
    }
  }
  m_unreadCount = 0;
  updateNotifBadge();
  setSidebarBadge(7, false);
  // Restore empty state
  if (!m_notifPopup->findChild<QLabel *>("notifEmptyLabel")) {
    auto *emptyLbl = new QLabel(tr("No notifications."));
    emptyLbl->setObjectName("notifEmptyLabel");
    emptyLbl->setAlignment(Qt::AlignCenter);
    emptyLbl->setStyleSheet(
        QString("font-size: 12px; color: %1; background: transparent; padding: 40px;")
            .arg(ThemeManager::instance().color("text_muted")));
    m_notifList->insertWidget(0, emptyLbl);
  }
}

void MainWindow::onSidebarItemClicked(int index) {
  ui->pageStack->setCurrentIndex(index);
  animatePageEntrance(ui->pageStack->currentWidget());
  if (index == 7) setSidebarBadge(7, false);
}

void MainWindow::animatePageEntrance(QWidget *page) {
  if (!page) return;
  page->setGraphicsEffect(nullptr);
}

void MainWindow::setStatus(const QString &status, const QString &color) {
  if (ui->sidebarStatusLabel) {
    ui->sidebarStatusLabel->setText(status);
    ui->sidebarStatusLabel->setStyleSheet(
        QString("color: %1; font-weight: bold; font-size: 11px;").arg(color));
  }
  if (trayWrapper) {
    trayWrapper->setToolTip("Entropy-AV: " + status);
  }
}

void MainWindow::updateStatusUI() {
  bool secure = SettingsManager::instance().getAutoScanEnabled();
  auto dbStatus = updateManager->getDatabaseStatus();

  QString statusText;
  QString color;

  auto &tm2 = ThemeManager::instance();
  if (!secure) {
    statusText = tr("System At Risk");
    color = tm2.color("danger");
  } else if (dbStatus == UpdateManager::Obsolete) {
    statusText = tr("DB Obsolete");
    color = tm2.color("danger");
  } else if (dbStatus == UpdateManager::Outdated) {
    statusText = tr("DB Outdated");
    color = tm2.color("warning");
  } else {
    statusText = tr("System Protected");
    color = tm2.color("success");
  }

  // Tray Icon Sync
  if (trayWrapper) {
    TrayIcon::Status ts = TrayIcon::Safe;
    if (color == tm2.color("danger"))
      ts = TrayIcon::Danger;
    else if (color == tm2.color("warning"))
      ts = TrayIcon::Warning;

    trayWrapper->setStatus(ts);
  }

  // Update Sidebar Footer
  if (ui->sidebarStatusLabel) {
    ui->sidebarStatusLabel->setText(statusText);
    ui->sidebarStatusLabel->setStyleSheet(
        QString("color: %1; font-weight: bold; font-size: 11px;").arg(color));
  }

  if (ui->sidebarVersionLabel) {
    QDate date = updateManager->getDatabaseDate();
    QString dateStr = date.isValid() ? date.toString("yyyy-MM-dd") : tr("None");
    ui->sidebarVersionLabel->setText(tr("v%1 | DB: %2").arg(APP_VERSION).arg(dateStr));
  }

  // Update Sidebar status dot
  if (ui->statusDot) {
    ui->statusDot->setStyleSheet(
        QString("background-color: %1; border-radius: 4px;").arg(color));
  }

  setStatus(statusText, color);

  dashboardPage->setProtectionStatus(secure); // This handles the big shield
  dashboardPage->updateStats(signatureDb.signatureCount() +
                             CloudSignatureManager::instance().count());
}

void MainWindow::onDatabaseChanged() {
  if (dashboardPage)
    dashboardPage->refreshDashboard();
  if (aboutPage)
    aboutPage->refreshSignatureCounts();
  updateStatusUI();
}

void MainWindow::addLog(const QString &message, const QVariantMap &meta) {
  QListWidget *genLog = historyPage->findChild<QListWidget *>("genLog");
  if (genLog) {
    QString time = QDateTime::currentDateTime().toString("HH:mm:ss");
    QListWidgetItem *item = new QListWidgetItem(
        QString("[%1] %2").arg(time).arg(message));
    QVariantMap m = meta;
    if (!m.contains("fullTime"))
      m["fullTime"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    if (!m.contains("message"))
      m["message"] = message;
    if (!m.contains("category"))
      m["category"] = "info";
    item->setData(Qt::UserRole, m);
    genLog->addItem(item);
    genLog->scrollToBottom();
  }
}

void MainWindow::addRealTimeActivity(int count) {
  if (dashboardPage) {
    dashboardPage->addActivityPoint(count);
  }
}

void MainWindow::onHeuristicThreatFound(const QString &filePath,
                                        const QString &threatName,
                                        const QString &source) {
  QString msg = tr("HEURISTIC THREAT: %1 in %2 (Source: %3)")
                    .arg(threatName)
                    .arg(filePath)
                    .arg(source);
  addLog(msg);

  QListWidget *threatLog = historyPage->findChild<QListWidget *>("threatLog");
  if (threatLog) {
    QString time = QDateTime::currentDateTime().toString("HH:mm:ss");
    QVariantMap meta;
    meta["fullTime"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    meta["type"] = "heuristic";
    meta["threatName"] = threatName;
    meta["path"] = filePath;
    meta["source"] = source;
    QListWidgetItem *item = new QListWidgetItem(QString("[%1] %2").arg(time).arg(msg));
    item->setData(Qt::UserRole, meta);
    threatLog->addItem(item);
    threatLog->scrollToBottom();
  }
  setSidebarBadge(7, true);
  addNotification(tr("Heuristic Threat"), threatName, "threat");
}

void MainWindow::onScanStarted(const QString &path) {
  // Clear previous threats
  currentScanThreats.clear();
  lastScanPath = path;
  currentScanId = ScanHistoryManager::instance().addScan(path, 0, 0);

  // Notify scan dashboard
  scanDashboardPage->onScanStarted(path);

  // Switch to scan dashboard
  ui->sidebarList->setCurrentRow(1);

  scannerPage->updateScanStatus(tr("Scanning: %1").arg(path));
  int scanType = m_currentScanType;
  if (scanType == -1)
    scanType = 1;
  scannerPage->showProgress(scanType, true);
  scannerPage->updateProgress(scanType, 0);
  m_currentScanType = -1;
  setSidebarBadge(1, true);
}

void MainWindow::onScanProgress(int filesScanned, int threatsFound) {
  scannerPage->setStatsText(
      tr("Files: %1 | Threats: %2").arg(filesScanned).arg(threatsFound));

  scanDashboardPage->onScanProgress(filesScanned, threatsFound);
}

void MainWindow::onFileScanned(const QString &filePath) {
  scannerPage->updateCurrentFile(filePath);
  scanDashboardPage->onFileScanned(filePath);
}

void MainWindow::setBatchProcessScan(bool enabled) {
  m_isBatchProcessScan = enabled;
  if (enabled) {
    m_processResults.clear();
  }
}

void MainWindow::onProcessScanned(int pid, const QString &filePath,
                                  bool isClean, const QString &threatName) {
  if (m_isBatchProcessScan) {
    m_processResults.append({filePath, threatName, pid, isClean});
  }

  QString time = QDateTime::currentDateTime().toString("HH:mm:ss");
  QVariantMap meta;
  meta["fullTime"] = QDateTime::currentDateTime().toString(Qt::ISODate);
  meta["type"] = "process";
  meta["pid"] = pid;
  meta["path"] = filePath;
  meta["isClean"] = isClean;
  meta["threatName"] = threatName;

  if (isClean) {
    addLog(tr("Process Reviewed: %1 (Clean)").arg(filePath));
    QListWidget *scanLog = historyPage->findChild<QListWidget *>("scanLog");
    if (scanLog) {
      QListWidgetItem *item = new QListWidgetItem(
          QString("[%1] PROCESS: %2 (Clean)").arg(time).arg(filePath));
      item->setData(Qt::UserRole, meta);
      scanLog->addItem(item);
      scanLog->scrollToBottom();
    }
  } else {
    addLog(tr("Process Threat: %1 (%2)").arg(filePath).arg(threatName));
    QListWidget *threatLog = historyPage->findChild<QListWidget *>("threatLog");
    if (threatLog) {
      QVariantMap tmeta;
      tmeta["fullTime"] = QDateTime::currentDateTime().toString(Qt::ISODate);
      tmeta["type"] = "process";
      tmeta["threatName"] = threatName;
      tmeta["path"] = filePath;
      tmeta["pid"] = pid;
      tmeta["source"] = "ProcessScan";
      QListWidgetItem *item = new QListWidgetItem(
          QString("[%1] PROCESS: %2 (%3)").arg(time).arg(threatName).arg(filePath));
      item->setData(Qt::UserRole, tmeta);
      threatLog->addItem(item);
      threatLog->scrollToBottom();
    }
  }
}

void MainWindow::onScanComplete(int totalFiles, int totalThreats) {
  scannerPage->updateScanStatus(tr("Scan Complete"));
  scannerPage->updateProgress(100);
  scannerPage->showProgress(false);

  QString msg = tr("Scan finished. Files: %1, Threats: %2")
                    .arg(totalFiles)
                    .arg(totalThreats);
  addLog(msg);

  QListWidget *scanLog = historyPage->findChild<QListWidget *>("scanLog");
  if (scanLog) {
    QString time = QDateTime::currentDateTime().toString("HH:mm:ss");
    QVariantMap meta;
    meta["fullTime"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    meta["type"] = "scan_summary";
    meta["filesScanned"] = totalFiles;
    meta["threatsFound"] = totalThreats;
    meta["duration"] = "";
    QListWidgetItem *item = new QListWidgetItem(
        QString("[%1] %2").arg(time).arg(msg));
    item->setData(Qt::UserRole, meta);
    scanLog->addItem(item);
    scanLog->scrollToBottom();
  }

  // Update record
  if (currentScanId != -1) {
    ScanHistoryManager::instance().updateScan(currentScanId, totalFiles,
                                              totalThreats);
  }

  dashboardPage->updateStats(signatureDb.signatureCount() +
                             CloudSignatureManager::instance().count());

  scanDashboardPage->onScanComplete(totalFiles, totalThreats);

  if (m_isBatchProcessScan) {
    m_isBatchProcessScan = false;
    ScanSummaryDialog dlg(m_processResults, this);
    dlg.exec();
    m_processResults.clear();
    return; // Don't show standard scan finished message for batch scans
  }

  // Notify user
  if (totalThreats > 0) {
    StyledDialog::warning(
        this, tr("Scan Finished"),
        tr("Analysis complete. Found %1 threats!\n\nYou can manage them "
           "now or check the Protection history later.")
            .arg(totalThreats));
  } else {
    StyledDialog::information(
        this, tr("Scan Finished"),
        tr("Analysis complete. No threats found.\n\nYour system is safe."));
  }

  // Show results dialog if threats were found
  if (!currentScanThreats.isEmpty()) {
    ScanResultDialog dlg(currentScanThreats, this);
    if (dlg.exec() == QDialog::Accepted) {
      ScanResultDialog::Action action = dlg.getSelectedAction();
      QuarantineManager quarantine; // Or use singleton if implemented

      if (action == ScanResultDialog::QuarantineAll) {
        for (const auto &t : currentScanThreats) {
          if (quarantine.quarantineFile(t.path, t.name)) {
            ScanHistoryManager::instance().addQuarantine(t.path, "manual_scan",
                                                         t.name);
            HeuristicLearner::instance().recordVerdictByPath(t.path, true);
            addLog(tr("Quarantined: %1").arg(t.path));
          } else {
            addLog(tr("Failed to quarantine: %1").arg(t.path));
          }
        }
        StyledDialog::information(this, tr("Action Complete"),
                                  tr("Selected files have been quarantined."));

      } else if (action == ScanResultDialog::DeleteAll) {
        for (const auto &t : currentScanThreats) {
          QFile file(t.path);
          if (file.remove()) {
            HeuristicLearner::instance().recordVerdictByPath(t.path, true);
            addLog(tr("Deleted: %1").arg(t.path));
          } else {
            addLog(tr("Failed to delete: %1").arg(t.path));
          }
        }
        StyledDialog::information(this, tr("Action Complete"),
                                  tr("Selected files have been deleted."));
      } else if (action == ScanResultDialog::SandboxAll) {
        auto paths = dlg.getSandboxPaths();
        if (!paths.isEmpty()) {
          const int MAX_SANDBOX = 20;
          if (paths.size() > MAX_SANDBOX) {
            addLog(tr("Sandbox limited to %1 files (got %2)")
                       .arg(MAX_SANDBOX).arg(paths.size()));
            paths = paths.mid(0, MAX_SANDBOX);
          }

          auto remaining = std::make_shared<QStringList>(paths);
          auto total = std::make_shared<int>(paths.size());
          auto done = std::make_shared<int>(0);

          auto processNext = std::make_shared<std::function<void()>>();
          *processNext = [this, remaining, total, done,
                          processNext]() {
            if (remaining->isEmpty()) {
              addLog(tr("Sandbox analysis complete: %1/%2 files processed")
                         .arg(*done).arg(*total));
              return;
            }

            QString fp = remaining->takeFirst();
            auto *sb = new Sandbox(this);

            QObject::connect(sb, &Sandbox::analysisComplete, this,
              [this, sb, fp, processNext](const SandboxReport &report) {
                sandboxPage->addReport(report);
                addLog(tr("Sandbox result [%1]: %2")
                           .arg(fp, report.hasError()
                               ? report.errorMessage
                               : tr("Exit code %1").arg(report.exitCode)));
                sb->deleteLater();
                (*processNext)();
              });

            QObject::connect(sb, &Sandbox::analysisError, this,
              [this, sb, fp, processNext](const QString &path,
                                          const QString &err) {
                addLog(tr("Sandbox error [%1]: %2").arg(path, err));
                sb->deleteLater();
                (*processNext)();
              });

            sb->analyze(fp);
            addLog(tr("Sandbox analysis [%1/%2]: %3")
                       .arg(*done + 1).arg(*total).arg(fp));
            (*done)++;
          };

          ui->sidebarList->setCurrentRow(6);
          ui->pageStack->setCurrentWidget(sandboxPage);
          (*processNext)();
        }
      }
    } else {
      // User ignored threats → treat as clean (false positive feedback)
      for (const auto &t : currentScanThreats)
        HeuristicLearner::instance().recordVerdictByPath(t.path, false);
    }
    // Clear after handling
    currentScanThreats.clear();
    dashboardPage->updateStats(
        signatureDb.signatureCount()); // Refresh stats again
  }
  setSidebarBadge(1, false);
}

void MainWindow::onScanCancelled() {
  scannerPage->updateScanStatus(tr("Scan Cancelled"));
  scannerPage->updateProgress(0);
  scannerPage->showProgress(false);

  addLog(tr("Scan cancelled by user."));

  scanDashboardPage->onScanCancelled();
  setSidebarBadge(1, false);
}

void MainWindow::onScannerVirusFound(const QString &filePath,
                                     const QString &virusName,
                                     const QString &source) {
  QString msg = tr("THREAT DETECTED: %1 (%2) [Source: %3]")
                    .arg(virusName)
                    .arg(filePath)
                    .arg(source);
  addLog(msg);

  QListWidget *threatLog = historyPage->findChild<QListWidget *>("threatLog");
  if (threatLog) {
    QString time = QDateTime::currentDateTime().toString("HH:mm:ss");
    QVariantMap meta;
    meta["fullTime"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    meta["type"] = "signature";
    meta["threatName"] = virusName;
    meta["path"] = filePath;
    meta["source"] = source;
    QListWidgetItem *item = new QListWidgetItem(QString("[%1] %2").arg(time).arg(msg));
    item->setData(Qt::UserRole, meta);
    threatLog->addItem(item);
    threatLog->scrollToBottom();
  }

  // Record in history
  if (currentScanId != -1) {
    ScanHistoryManager::instance().addThreat(currentScanId, filePath, virusName,
                                             tr("Detected"));
  }

  // Collect for manual action
  // Add source to ThreatInfo
  currentScanThreats.append({filePath, virusName, source});
  setSidebarBadge(7, true);
  addNotification(tr("Threat Detected"), virusName, "threat");
}

void MainWindow::checkSystemHealth() {
  dashboardPage->updateStats();
  // Re-use logic for notifications from old MainWindow if needed
  // ...
}

void MainWindow::promptScan(const QString &deviceName) {
  bool autoScan = SettingsManager::instance().getAutoScanEnabled();
  if (autoScan) {
    QString typeStr = SettingsManager::instance().getAutoScanType();
    int type = (typeStr == "deep") ? 2 : 1;
    addLog(
        tr("Auto-scan started for %1 (Type: %2)").arg(deviceName).arg(typeStr));
    emit scanRequested(type, deviceName);
    return;
  }

  ScanPromptDialog dialog(deviceName, this);
  if (dialog.exec() == QDialog::Accepted) {
    emit scanRequested((int)dialog.getSelectedScanType(), deviceName);
  } else {
    addLog(tr("Auto-scan ignored by user."));
  }
}

void MainWindow::onProcessThreatFound(int pid, const QString &filePath,
                                      const QString &threatName) {
  addLog(tr("PROCESS THREAT: %1 (PID: %2) - %3")
             .arg(filePath)
             .arg(pid)
             .arg(threatName));

  QListWidget *threatLog = historyPage->findChild<QListWidget *>("threatLog");
  if (threatLog) {
    QString time = QDateTime::currentDateTime().toString("HH:mm:ss");
    QVariantMap meta;
    meta["fullTime"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    meta["type"] = "process";
    meta["threatName"] = threatName;
    meta["path"] = filePath;
    meta["pid"] = pid;
    QListWidgetItem *item = new QListWidgetItem(
        QString("[%1] PROCESS: %2 (%3)").arg(time).arg(threatName).arg(filePath));
    item->setData(Qt::UserRole, meta);
    threatLog->addItem(item);
    threatLog->scrollToBottom();
  }

  if (SettingsManager::instance().getInteractiveNotificationsEnabled()) {
    NotificationManager dlg(filePath, threatName, pid, this);
    if (dlg.exec() == QDialog::Accepted) {
      auto action = dlg.getAction();
      if (action == NotificationManager::Whitelist) {
        WhitelistManager::instance().addPath(filePath);
        addLog(tr("User whitelisted process: %1").arg(filePath));
      } else if (action == NotificationManager::Terminate) {
        // The termination is already handled in main.cpp because it's connected
        // to scanner. But if interactive is ON, maybe we want to PREVENT
        // auto-termination unless user says so? Actually, current main.cpp
        // logic TERMINATES if autoTerminate is on. If we want FULL manual
        // control, we should ensure main.cpp only terminates if user agreed.
      }
    }
  }
  setSidebarBadge(7, true);
  addNotification(tr("Process Threat"), QString("%1 (PID %2)").arg(threatName).arg(pid), "threat");
}

void MainWindow::closeEvent(QCloseEvent *event) {
  // Minimize to tray logic if needed
  QMainWindow::closeEvent(event);
}

// Reuse existing tools logic
void MainWindow::onQuarantineClicked() {
  QDialog dlg(this);
  dlg.setWindowTitle(tr("Quarantine Manager"));
  dlg.resize(700, 450);
  QVBoxLayout layout(&dlg);

  QLabel *title = new QLabel(tr("Quarantined Items"));
  title->setStyleSheet(QString("font-size: 18px; font-weight: bold; color: %1;").arg(ThemeManager::instance().color("text_primary")));
  layout.addWidget(title);

  QTableWidget *table = new QTableWidget(&dlg);
  table->setColumnCount(4);
  table->setHorizontalHeaderLabels({tr("Original File"), tr("Threat"),
                                    tr("Date Quarantined"), tr("Actions")});
  table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  layout.addWidget(table);

  std::function<void()> populate;
  populate = [&]() {
    table->setRowCount(0);
    auto files = ScanHistoryManager::instance().getQuarantineFiles();
    for (const auto &f : files) {
      int row = table->rowCount();
      table->insertRow(row);
      table->setItem(row, 0, new QTableWidgetItem(f.originalPath));
      table->setItem(row, 1, new QTableWidgetItem(f.virusName));
      table->setItem(
          row, 2,
          new QTableWidgetItem(f.timestamp.toString("yyyy-MM-dd HH:mm")));

      QWidget *btnWidget = new QWidget();
      QHBoxLayout *h = new QHBoxLayout(btnWidget);
      h->setContentsMargins(4, 2, 4, 2);
      h->setSpacing(8);

      QPushButton *resBtn = new QPushButton(tr("Restore"));
      QPushButton *delBtn = new QPushButton(tr("Delete"));
      QPushButton *sbBtn = new QPushButton(tr("Sandbox"));
      resBtn->setStyleSheet(
          QString("background-color: %1; color: white; "
                  "border-radius: 4px; padding: 4px;")
              .arg(ThemeManager::instance().color("success")));
      delBtn->setStyleSheet(
          QString("background-color: %1; color: white; "
                  "border-radius: 4px; padding: 4px;")
              .arg(ThemeManager::instance().color("danger")));
      sbBtn->setStyleSheet(
          QString("background-color: %1; color: white; "
                  "border-radius: 4px; padding: 4px;")
              .arg(ThemeManager::instance().color("warning")));

      connect(resBtn, &QPushButton::clicked, [&, f]() {
        QFile file(f.quarantinePath);
        QString dest = f.originalPath;

        // Helper to restore permissions
        auto fixPermissions = [](const QString &p) {
          QFile target(p);
          target.setPermissions(QFile::ReadOwner | QFile::WriteOwner |
                                QFile::ReadUser | QFile::WriteUser |
                                QFile::ReadGroup | QFile::ReadOther);
        };

        if (file.exists() && file.rename(dest)) {
          fixPermissions(dest);
          ScanHistoryManager::instance().removeQuarantine(f.id);
          StyledDialog::information(nullptr, tr("Success"),
                                   tr("File restored."));
          populate();
        } else {
          // Try copy if rename fails (e.g. cross-filesystem)
          if (file.exists() && file.copy(dest)) {
            fixPermissions(dest);
            file.remove();
            ScanHistoryManager::instance().removeQuarantine(f.id);
            StyledDialog::information(nullptr, tr("Success"),
                                     tr("File restored."));
            populate();
          } else {
            StyledDialog::critical(nullptr, tr("Error"),
                                  tr("Failed to restore file. Check "
                                     "permissions or if file exists."));
          }
        }
      });

      connect(delBtn, &QPushButton::clicked, [&, f]() {
        QFile file(f.quarantinePath);
        if (file.exists()) {
          file.remove();
        }
        ScanHistoryManager::instance().removeQuarantine(f.id);
        populate();
      });

      connect(sbBtn, &QPushButton::clicked, [this, f]() {
        Sandbox *sb = new Sandbox(this);
        connect(sb, &Sandbox::analysisComplete, this,
          [this, sb](const SandboxReport &report) {
            sandboxPage->addReport(report);
            sb->deleteLater();
          });
        connect(sb, &Sandbox::analysisError, this,
          [this, sb](const QString &fp, const QString &err) {
            addLog(tr("Sandbox error [%1]: %2").arg(fp, err));
            sb->deleteLater();
          });
        QString target = f.quarantinePath;
        if (!QFile::exists(target)) target = f.originalPath;
        if (QFile::exists(target)) {
          sb->analyze(target);
          ui->sidebarList->setCurrentRow(6);
          ui->pageStack->setCurrentWidget(sandboxPage);
          addLog(tr("Sandbox analysis started for: %1").arg(target));
        }
      });

      h->addWidget(resBtn);
      h->addWidget(delBtn);
      h->addWidget(sbBtn);
      table->setCellWidget(row, 3, btnWidget);
    }
  };

  populate();

  // Add Clear All button
  QPushButton *clearAllBtn = new QPushButton(tr("Clear All (Delete Files)"));
  clearAllBtn->setObjectName("dangerBtn");
  layout.addWidget(clearAllBtn);

  connect(clearAllBtn, &QPushButton::clicked, [&]() {
    if (StyledDialog::question(
            nullptr, tr("Confirm"),
            tr("Are you sure you want to delete ALL quarantined files? This "
               "cannot be undone."))) {
      auto files = ScanHistoryManager::instance().getQuarantineFiles();
      for (const auto &f : files) {
        QFile file(f.quarantinePath);
        if (file.exists()) {
          file.remove();
        }
        ScanHistoryManager::instance().removeQuarantine(f.id);
      }
      populate();
    }
  });

  dlg.exec();
}

void MainWindow::onWhitelistClicked() {
  QDialog dlg(this);
  dlg.setWindowTitle(tr("Whitelist Manager"));
  dlg.resize(500, 400);
  QVBoxLayout layout(&dlg);

  QLabel *title = new QLabel(tr("Allowed Items"));
  title->setStyleSheet(QString("font-size: 18px; font-weight: bold; color: %1;").arg(ThemeManager::instance().color("text_primary")));
  layout.addWidget(title);

  QListWidget *list = new QListWidget(&dlg);
  layout.addWidget(list);

  // Simple populate for now
  auto items = WhitelistManager::instance().getWhitelistedPaths();
  for (const auto &item : items) {
    list->addItem(item);
  }

  QHBoxLayout *btnLayout = new QHBoxLayout();
  QPushButton *addBtn = new QPushButton(tr("Add..."));
  QPushButton *remBtn = new QPushButton(tr("Remove"));
  btnLayout->addWidget(addBtn);
  btnLayout->addWidget(remBtn);
  layout.addLayout(btnLayout);

  connect(addBtn, &QPushButton::clicked, [&]() {
    QString path = QFileDialog::getExistingDirectory(
        this, tr("Select Folder to Whitelist")); // Or file
    if (!path.isEmpty()) {
      WhitelistManager::instance().addPath(path);
      list->addItem(path);
    }
  });

  connect(remBtn, &QPushButton::clicked, [&]() {
    QList<QListWidgetItem *> selected = list->selectedItems();
    for (auto *item : selected) {
      WhitelistManager::instance().removePath(item->text());
      delete item; // Remove from UI
    }
  });

  dlg.exec();
}

void MainWindow::onRepairDriveClicked() {
  // Existing logic...
  QString drive = QInputDialog::getText(this, tr("Repair Drive"),
                                        tr("Enter Drive Letter (e.g. E:):"));
  if (!drive.isEmpty()) {
    QProcess::startDetached("chkdsk", QStringList() << drive << "/f");
  }
}
