// SPDX-License-Identifier: GPL-3.0-or-later

#include "ScanDashboardPage.hpp"
#include "DetailDialog.hpp"
#include "ScanHistoryManager.hpp"
#include "ThemeManager.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QTableWidget>
#include <QTextEdit>

#include <QHeaderView>
#include <QProgressBar>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QLabel>
#include <QHBoxLayout>
#include <QDateTime>

ScanDashboardPage::ScanDashboardPage(QWidget *parent)
    : QWidget(parent) {
    setupUI();

    refreshTimer = new QTimer(this);
    refreshTimer->setInterval(1000);
    connect(refreshTimer, &QTimer::timeout, this, [this]() {
        updateActiveScansTable();
        updateQueueTable();
    });
    refreshTimer->start();

    loadHistoryFromDB();
}

ScanDashboardPage::~ScanDashboardPage() {}

void ScanDashboardPage::setupUI() {
    auto &tm = ThemeManager::instance();
    auto C = [&](const QString &k) { return tm.color(k); };

    mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(24, 24, 24, 24);
    mainLayout->setSpacing(16);

    // Title
    QLabel *title = new QLabel(tr("Scan Dashboard"));
    title->setObjectName("sdpTitle");
    title->setStyleSheet(QString("font-size: 22px; font-weight: 700; color: %1;").arg(C("text_primary")));
    mainLayout->addWidget(title);

    QLabel *subtitle = new QLabel(tr("Monitor active, queued, and historical scans"));
    subtitle->setObjectName("sdpSubtitle");
    subtitle->setStyleSheet(QString("font-size: 13px; color: %1; margin-bottom: 8px;").arg(C("text_muted")));
    mainLayout->addWidget(subtitle);

    // --- Active Scans Section ---
    activeLabel = new QLabel(tr("Active Scan"));
    activeLabel->setStyleSheet(QString("font-size: 15px; font-weight: 600; color: %1;").arg(C("accent")));
    mainLayout->addWidget(activeLabel);

    activeTable = new QTableWidget(0, 5, this);
    activeTable->setHorizontalHeaderLabels({
        tr("Path"), tr("Progress"), tr("Files"), tr("Threats"), tr("Action")
    });
    activeTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    activeTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    activeTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    activeTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    activeTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    activeTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    activeTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    activeTable->verticalHeader()->setVisible(false);
    activeTable->setMinimumHeight(80);
    activeTable->setStyleSheet(QString(
        "QTableWidget { background: %1; border-radius: 8px; "
        "color: %2; gridline-color: transparent; }"
        "QHeaderView::section { background: transparent; color: %3; border: none; "
        "border-bottom: 1px solid %4; padding: 8px 6px; font-weight: 600; font-size: 11px; }"
        "QTableWidget::item { padding: 6px; }"
        "QTableWidget::item:selected { background: %5; color: %2; }"
    ).arg(C("bg_secondary"), C("text_primary"), C("text_muted"), C("border"), C("accent")));

    connect(activeTable, &QTableWidget::cellDoubleClicked, this,
            [this](int, int) { showActiveScanDetailDialog(); });
    mainLayout->addWidget(activeTable);

    // --- Queue Section ---
    queueLabel = new QLabel(tr("Queued Scans"));
    queueLabel->setStyleSheet(QString("font-size: 15px; font-weight: 600; color: %1;").arg(C("warning")));
    mainLayout->addWidget(queueLabel);

    queueTable = new QTableWidget(0, 4, this);
    queueTable->setHorizontalHeaderLabels({
        tr("Path"), tr("Type"), tr("Queued At"), tr("Action")
    });
    queueTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    queueTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    queueTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    queueTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    queueTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    queueTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    queueTable->verticalHeader()->setVisible(false);
    queueTable->setMinimumHeight(80);
    queueTable->setStyleSheet(QString(
        "QTableWidget { background: %1; border-radius: 8px; "
        "color: %2; gridline-color: transparent; }"
        "QHeaderView::section { background: transparent; color: %3; border: none; "
        "border-bottom: 1px solid %4; padding: 8px 6px; font-weight: 600; font-size: 11px; }"
        "QTableWidget::item { padding: 6px; }"
        "QTableWidget::item:selected { background: %5; color: %2; }"
    ).arg(C("bg_secondary"), C("text_primary"), C("text_muted"), C("border"), C("accent")));
    mainLayout->addWidget(queueTable);

    // --- History Section ---
    historyLabel = new QLabel(tr("Scan History"));
    historyLabel->setStyleSheet(QString("font-size: 15px; font-weight: 600; color: %1;").arg(C("text_primary")));
    mainLayout->addWidget(historyLabel);

    historyTable = new QTableWidget(0, 6, this);
    historyTable->setHorizontalHeaderLabels({
        tr("Date/Time"), tr("Type"), tr("Files"), tr("Threats"), tr("Path"), tr("Status")
    });
    historyTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    historyTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    historyTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    historyTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    historyTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    historyTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    historyTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    historyTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    historyTable->verticalHeader()->setVisible(false);
    historyTable->setMinimumHeight(120);
    historyTable->setStyleSheet(QString(
        "QTableWidget { background: %1; border-radius: 8px; "
        "color: %2; gridline-color: transparent; }"
        "QHeaderView::section { background: transparent; color: %3; border: none; "
        "border-bottom: 1px solid %4; padding: 8px 6px; font-weight: 600; font-size: 11px; }"
        "QTableWidget::item { padding: 6px; }"
        "QTableWidget::item:selected { background: %5; color: %2; }"
    ).arg(C("bg_secondary"), C("text_primary"), C("text_muted"), C("border"), C("accent")));
    mainLayout->addWidget(historyTable);

    connect(historyTable, &QTableWidget::cellDoubleClicked, this,
            [this](int row, int) {
              if (row < 0 || row >= historyScans.size())
                return;
              showScanDetailDialog(historyScans[row]);
            });
}

void ScanDashboardPage::addScanToQueue(int type, const QString &path) {
    ScanTask task;
    task.id = nextScanId++;
    task.path = path;
    task.type = type;
    task.status = tr("Queued");
    task.startTime = QDateTime::currentDateTime();
    queuedScans.append(task);
    refreshTables();
}

void ScanDashboardPage::onScanStarted(const QString &path) {
    // If there's already an active scan with the same path, ignore duplicate
    for (const auto &a : activeScans)
        if (a.path == path && a.active) return;

    if (!queuedScans.isEmpty()) {
        ScanTask task = queuedScans.takeFirst();
        task.active = true;
        task.progress = 0;
        task.status = tr("Scanning");
        activeScans.append(task);
    } else {
        // Direct start (IPC external request, not queued via UI)
        ScanTask task;
        task.id = nextScanId++;
        task.path = path;
        task.type = 1;
        task.active = true;
        task.progress = 0;
        task.status = tr("Scanning");
        task.startTime = QDateTime::currentDateTime();
        activeScans.append(task);
    }
    refreshTables();
}

void ScanDashboardPage::onScanProgress(int filesScanned, int threatsFound) {
    if (!activeScans.isEmpty()) {
        activeScans.last().filesScanned = filesScanned;
        activeScans.last().threatsFound = threatsFound;
        activeScans.last().progress = qMin(filesScanned, 9999);
    }
    // Don't refresh tables on every progress tick, timer handles it
}

void ScanDashboardPage::onScanComplete(int totalFiles, int totalThreats) {
    if (activeScans.isEmpty()) return;
    // Close live detail dialog if open
    if (m_activeDetailDlg) {
        m_activeDetailDlg->close();
        m_activeDetailDlg = nullptr;
        m_dlgCurrentFile = nullptr;
        m_dlgFileTable = nullptr;
    }
    ScanTask completed = activeScans.takeLast();
    completed.active = false;
    completed.filesScanned = totalFiles;
    completed.threatsFound = totalThreats;
    completed.progress = 100;
    completed.status = totalThreats > 0 ? tr("Threats Found") : tr("Clean");

    historyScans.prepend(completed);
    while (historyScans.size() > 50)
        historyScans.removeLast();

    refreshTables();
}

void ScanDashboardPage::onScanCancelled() {
    if (!activeScans.isEmpty()) {
        ScanTask cancelled = activeScans.takeLast();
        cancelled.active = false;
        cancelled.status = tr("Cancelled");
        historyScans.prepend(cancelled);
        while (historyScans.size() > 50)
            historyScans.removeLast();
    }
    refreshTables();
}

void ScanDashboardPage::onFileScanned(const QString &filePath) {
    m_lastScannedFiles.append(filePath);
    if (m_lastScannedFiles.size() > 100)
        m_lastScannedFiles.removeFirst();

    // Update live dialog if open
    if (m_activeDetailDlg && m_dlgCurrentFile) {
        m_dlgCurrentFile->setText(
            tr("Scanning: %1").arg(filePath));

        if (m_dlgFileTable) {
            int row = m_dlgFileTable->rowCount();
            m_dlgFileTable->insertRow(0);
            m_dlgFileTable->setItem(0, 0, new QTableWidgetItem(filePath));
            // Keep last 500
            while (m_dlgFileTable->rowCount() > 500)
                m_dlgFileTable->removeRow(m_dlgFileTable->rowCount() - 1);
        }
    }
}

void ScanDashboardPage::refreshTables() {
    updateActiveScansTable();
    updateQueueTable();
    updateHistoryTable();
}

void ScanDashboardPage::updateActiveScansTable() {
    activeTable->setRowCount(0);

    if (activeScans.isEmpty()) {
        activeLabel->setText(tr("Active Scan"));
        return;
    }

    activeLabel->setText(tr("Active Scan (%1)").arg(activeScans.size()));

    for (const ScanTask &task : activeScans) {
        int row = activeTable->rowCount();
        activeTable->insertRow(row);

        activeTable->setItem(row, 0, new QTableWidgetItem(task.path));

        // Progress bar widget
        QWidget *progressWidget = new QWidget();
        QHBoxLayout *pLayout = new QHBoxLayout(progressWidget);
        pLayout->setContentsMargins(4, 2, 4, 2);

        QProgressBar *bar = new QProgressBar();
        if (task.progress == 100) {
            bar->setRange(0, 100);
            bar->setValue(100);
        } else {
            bar->setRange(0, 0);
        }
        bar->setTextVisible(true);
        bar->setFixedWidth(180);
        bar->setFixedHeight(20);
        QString progressText = task.progress == 100
            ? QString("100%")
            : QString(tr("Files: %1")).arg(task.filesScanned);
        bar->setFormat(progressText);
        bar->setStyleSheet(QString(
            "QProgressBar { background: %1; border: none; border-radius: 10px; "
            "text-align: center; color: white; font-size: 11px; }"
            "QProgressBar::chunk { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, "
            "stop:0 %2, stop:1 %3); border-radius: 10px; }"
        ).arg(ThemeManager::instance().color("bg_primary"),
              ThemeManager::instance().color("success"),
              ThemeManager::instance().color("accent")));
        pLayout->addWidget(bar);
        pLayout->addStretch();
        activeTable->setCellWidget(row, 1, progressWidget);

        activeTable->setItem(row, 2, new QTableWidgetItem(
            QString::number(task.filesScanned)));
        activeTable->setItem(row, 3, new QTableWidgetItem(
            QString::number(task.threatsFound)));

        // Cancel button
        QPushButton *cancelBtn = new QPushButton(tr("Cancel"));
        cancelBtn->setObjectName("dangerBtn");
        cancelBtn->setFixedSize(80, 30);
        cancelBtn->setStyleSheet(
            "QPushButton#dangerBtn { padding: 2px 8px; }");
        connect(cancelBtn, &QPushButton::clicked, this, [this]() {
            emit requestCancelScan();
        });
        activeTable->setCellWidget(row, 4, cancelBtn);
    }
}

void ScanDashboardPage::updateQueueTable() {
    queueTable->setRowCount(0);

    if (queuedScans.isEmpty()) {
        queueLabel->setText(tr("Queued Scans"));
        return;
    }

    queueLabel->setText(tr("Queued Scans (%1)").arg(queuedScans.size()));

    for (const ScanTask &task : queuedScans) {
        int row = queueTable->rowCount();
        queueTable->insertRow(row);

        queueTable->setItem(row, 0, new QTableWidgetItem(task.path));
        queueTable->setItem(row, 1, new QTableWidgetItem(formatScanType(task.type)));
        queueTable->setItem(row, 2, new QTableWidgetItem(formatTime(task.startTime)));

        // Remove button
        int taskId = task.id;
        QPushButton *rmBtn = new QPushButton(tr("Remove"));
        rmBtn->setObjectName("dangerBtn");
        rmBtn->setFixedSize(70, 26);
        connect(rmBtn, &QPushButton::clicked, this, [this, taskId]() {
            for (int i = 0; i < queuedScans.size(); ++i) {
                if (queuedScans[i].id == taskId) {
                    queuedScans.removeAt(i);
                    refreshTables();
                    break;
                }
            }
        });
        queueTable->setCellWidget(row, 3, rmBtn);
    }
}

void ScanDashboardPage::updateHistoryTable() {
    historyTable->setRowCount(0);

    if (historyScans.isEmpty()) {
        // Try loading from DB
        loadHistoryFromDB();
    }

    historyLabel->setText(tr("Scan History (%1)").arg(historyScans.size()));

    for (const ScanTask &task : historyScans) {
        int row = historyTable->rowCount();
        historyTable->insertRow(row);

        historyTable->setItem(row, 0, new QTableWidgetItem(formatTime(task.startTime)));
        historyTable->setItem(row, 1, new QTableWidgetItem(formatScanType(task.type)));
        historyTable->setItem(row, 2, new QTableWidgetItem(QString::number(task.filesScanned)));
        historyTable->setItem(row, 3, new QTableWidgetItem(QString::number(task.threatsFound)));
        historyTable->setItem(row, 4, new QTableWidgetItem(task.path));

        auto *statusItem = new QTableWidgetItem(task.status);
        if (task.threatsFound > 0)
            statusItem->setForeground(QColor(ThemeManager::instance().color("danger")));
        else if (task.status == tr("Clean"))
            statusItem->setForeground(QColor(ThemeManager::instance().color("success")));
        historyTable->setItem(row, 5, statusItem);
    }
}

void ScanDashboardPage::showActiveScanDetailDialog() {
    if (activeScans.isEmpty()) return;
    if (m_activeDetailDlg) {
        m_activeDetailDlg->raise();
        m_activeDetailDlg->activateWindow();
        return;
    }

    const ScanTask &task = activeScans.first();
    auto &tm = ThemeManager::instance();
    auto C = [&](const QString &k) { return tm.color(k); };

    m_activeDetailDlg = new QDialog(this);
    m_activeDetailDlg->setWindowTitle(tr("Scan in Progress — %1").arg(task.path));
    m_activeDetailDlg->resize(700, 500);
    m_activeDetailDlg->setAttribute(Qt::WA_DeleteOnClose);
    m_activeDetailDlg->setStyleSheet(
        QString("background: %1; color: %2;")
            .arg(C("bg_primary"), C("text_primary")));
    connect(m_activeDetailDlg, &QDialog::finished, this, [this]() {
        m_activeDetailDlg = nullptr;
        m_dlgCurrentFile = nullptr;
        m_dlgFileTable = nullptr;
    });

    auto *lay = new QVBoxLayout(m_activeDetailDlg);
    lay->setSpacing(10);
    lay->setContentsMargins(16, 16, 16, 16);

    // Current file
    auto *curLabel = new QLabel(tr("📄 Currently Scanning:"));
    curLabel->setStyleSheet(
        QString("font-size: 13px; font-weight: 600; color: %1; background: transparent;")
            .arg(C("text_primary")));
    lay->addWidget(curLabel);

    m_dlgCurrentFile = new QLabel(
        m_lastScannedFiles.isEmpty()
            ? tr("(waiting...)")
            : m_lastScannedFiles.last());
    m_dlgCurrentFile->setWordWrap(true);
    m_dlgCurrentFile->setStyleSheet(
        QString("font-size: 12px; color: %1; padding: 8px; "
                "background: %2; border-radius: 4px;")
            .arg(C("accent"), C("bg_secondary")));
    lay->addWidget(m_dlgCurrentFile);

    // Recent files
    auto *recentLabel = new QLabel(tr("Recently Scanned Files"));
    recentLabel->setStyleSheet(
        QString("font-size: 13px; font-weight: 600; color: %1; "
                "margin-top: 8px; background: transparent;")
            .arg(C("text_primary")));
    lay->addWidget(recentLabel);

    m_dlgFileTable = new QTableWidget(0, 2);
    m_dlgFileTable->setHorizontalHeaderLabels({tr("File"), tr("Time")});
    m_dlgFileTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_dlgFileTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_dlgFileTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_dlgFileTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_dlgFileTable->verticalHeader()->setVisible(false);
    m_dlgFileTable->setStyleSheet(QString(
        "QTableWidget { background: %1; border-radius: 6px; "
        "color: %2; gridline-color: transparent; }"
        "QHeaderView::section { background: transparent; color: %3; border: none; "
        "border-bottom: 1px solid %4; padding: 6px; font-weight: 600; font-size: 11px; }"
        "QTableWidget::item { padding: 4px; }")
                                      .arg(C("bg_secondary"), C("text_primary"),
                                           C("text_muted"), C("border")));

    // Populate with existing scanned files (most recent first)
    for (int i = m_lastScannedFiles.size() - 1; i >= 0; --i) {
        int r = m_dlgFileTable->rowCount();
        m_dlgFileTable->insertRow(r);
        m_dlgFileTable->setItem(r, 0, new QTableWidgetItem(m_lastScannedFiles[i]));
    }

    lay->addWidget(m_dlgFileTable, 1);

    // Close button
    auto *closeBtn = new QPushButton(tr("Close"));
    closeBtn->setStyleSheet(
        QString("QPushButton { background: %1; color: #fff; border: none; "
                "padding: 8px 20px; border-radius: 6px; font-weight: 600; }"
                "QPushButton:hover { background: %2; }")
            .arg(C("accent"), QColor(C("accent")).darker(120).name()));
    connect(closeBtn, &QPushButton::clicked, m_activeDetailDlg, &QDialog::close);
    lay->addWidget(closeBtn);

    m_activeDetailDlg->show();
}

void ScanDashboardPage::showScanDetailDialog(const ScanTask &task) {
    auto &tm = ThemeManager::instance();
    auto C = [&](const QString &k) { return tm.color(k); };

    QDialog dlg(this);
    dlg.setWindowTitle(tr("Scan Results — %1").arg(task.path));
    dlg.resize(650, 450);
    dlg.setStyleSheet(QString("background: %1; color: %2;")
                          .arg(C("bg_primary"), C("text_primary")));

    auto *lay = new QVBoxLayout(&dlg);
    lay->setSpacing(12);

    // Summary
    auto *summary = new QLabel(
        tr("<b>Path:</b> %1<br>"
           "<b>Type:</b> %2<br>"
           "<b>Date:</b> %3<br>"
           "<b>Files Scanned:</b> %4<br>"
           "<b>Threats Found:</b> %5<br>"
           "<b>Status:</b> %6")
            .arg(task.path, formatScanType(task.type),
                 formatTime(task.startTime),
                 QString::number(task.filesScanned),
                 QString::number(task.threatsFound), task.status));
    summary->setWordWrap(true);
    summary->setStyleSheet(QString("font-size: 13px; padding: 12px; "
                                   "background: %1; border-radius: 6px;")
                               .arg(C("bg_secondary")));
    lay->addWidget(summary);

    // Threats table
    auto *threatLabel = new QLabel(tr("Threats Detected"));
    threatLabel->setStyleSheet(
        QString("font-size: 14px; font-weight: 600; color: %1;")
            .arg(C("danger")));
    lay->addWidget(threatLabel);

    auto *threatTable = new QTableWidget(0, 3);
    threatTable->setHorizontalHeaderLabels(
        {tr("File"), tr("Threat"), tr("Action")});
    threatTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    threatTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    threatTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    threatTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    threatTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    threatTable->verticalHeader()->setVisible(false);
    threatTable->setMinimumHeight(100);
    threatTable->setStyleSheet(QString(
        "QTableWidget { background: %1; border-radius: 6px; "
        "color: %2; gridline-color: transparent; }"
        "QHeaderView::section { background: transparent; color: %3; border: none; "
        "border-bottom: 1px solid %4; padding: 6px; font-weight: 600; font-size: 11px; }"
        "QTableWidget::item { padding: 4px; }")
                                   .arg(C("bg_secondary"), C("text_primary"),
                                        C("text_muted"), C("border")));

    // Try loading threats from DB
    auto threats = ScanHistoryManager::instance().getThreatsByScanId(task.id);
    for (const auto &t : threats) {
        int r = threatTable->rowCount();
        threatTable->insertRow(r);
        threatTable->setItem(r, 0, new QTableWidgetItem(t.filePath));
        threatTable->setItem(r, 1, new QTableWidgetItem(t.virusName));
        auto *act = new QTableWidgetItem(t.action.isEmpty() ? tr("Detected") : t.action);
        act->setForeground(QColor(C("danger")));
        threatTable->setItem(r, 2, act);
    }

    if (threats.isEmpty() && task.threatsFound > 0) {
        // Threats exist per task but not in DB (in-memory scan)
        auto *na = new QTableWidgetItem(tr("(details not stored in DB)"));
        na->setForeground(QColor(C("text_muted")));
        threatTable->insertRow(0);
        threatTable->setItem(0, 0, na);
    } else if (threats.isEmpty()) {
        auto *clean = new QTableWidgetItem(tr("No threats — scan was clean"));
        clean->setForeground(QColor(C("success")));
        threatTable->insertRow(0);
        threatTable->setItem(0, 0, clean);
    }

    lay->addWidget(threatTable, 1);

    // Close button
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    buttons->setStyleSheet(QString(
        "QPushButton { background: %1; color: %2; border: none; "
        "padding: 8px 20px; border-radius: 6px; font-weight: 600; }"
        "QPushButton:hover { background: %3; }")
                               .arg(C("accent"), "#fff",
                                    QColor(C("accent")).darker(120).name()));
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    lay->addWidget(buttons);

    dlg.exec();
}

void ScanDashboardPage::loadHistoryFromDB() {
    auto records = ScanHistoryManager::instance().getRecentScans(30);
    for (const auto &r : records) {
        ScanTask task;
        task.id = r.id;
        task.path = r.path;
        task.type = 1; // DB does not store type; default to Quick
        task.filesScanned = r.filesScanned;
        task.threatsFound = r.threatsFound;
        task.status = r.threatsFound > 0 ? tr("Threats Found") : tr("Clean");
        task.startTime = r.timestamp;
        task.progress = 100;
        historyScans.append(task);
    }
}

QString ScanDashboardPage::formatScanType(int type) const {
    switch (type) {
    case 1: return tr("Quick");
    case 2: return tr("Full");
    case 3: return tr("Custom");
    case 4: return tr("Process");
    default: return tr("Unknown");
    }
}

QString ScanDashboardPage::formatTime(const QDateTime &dt) const {
    if (!dt.isValid())
        return QString("-");
    return dt.toString("yyyy-MM-dd HH:mm:ss");
}

void ScanDashboardPage::reloadTheme() {
    auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
    auto set = [&](const QString &name, const QString &style) {
        auto *l = findChild<QLabel *>(name);
        if (l) l->setStyleSheet(style);
    };
    set("sdpTitle", QString("font-size: 22px; font-weight: 700; color: %1;").arg(C("text_primary")));
    set("sdpSubtitle", QString("font-size: 13px; color: %1; margin-bottom: 8px;").arg(C("text_muted")));
    activeLabel->setStyleSheet(QString("font-size: 15px; font-weight: 600; color: %1;").arg(C("accent")));
    queueLabel->setStyleSheet(QString("font-size: 15px; font-weight: 600; color: %1;").arg(C("warning")));
    historyLabel->setStyleSheet(QString("font-size: 15px; font-weight: 600; color: %1;").arg(C("text_primary")));

    QString tblSS = QString(
        "QTableWidget { background: %1; border-radius: 8px; "
        "color: %2; gridline-color: transparent; }"
        "QHeaderView::section { background: transparent; color: %3; border: none; "
        "border-bottom: 1px solid %4; padding: 8px 6px; font-weight: 600; font-size: 11px; }"
        "QTableWidget::item { padding: 6px; }"
        "QTableWidget::item:selected { background: %5; color: %2; }"
    ).arg(C("bg_secondary"), C("text_primary"), C("text_muted"), C("border"), C("accent"));
    activeTable->setStyleSheet(tblSS);
    queueTable->setStyleSheet(tblSS);
    historyTable->setStyleSheet(tblSS);
    refreshTables();
}
