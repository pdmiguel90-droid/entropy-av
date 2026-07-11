// SPDX-License-Identifier: GPL-3.0-or-later

#include "ScanSummaryDialog.hpp"
#include "DetailDialog.hpp"
#include "ProcessMonitor.hpp"
#include "WhitelistManager.hpp"
#include "ThemeManager.hpp"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>

ScanSummaryDialog::ScanSummaryDialog(const QVector<ScanResult> &results, QWidget *parent)
    : QDialog(parent), m_results(results) {

    auto C = [](const QString &k) { return ThemeManager::instance().color(k); };

    setWindowTitle(tr("Scan Result Summary"));
    resize(700, 500);
    setStyleSheet(QString("background-color: %1; color: %2;").arg(C("bg_primary"), C("text_primary")));

    QVBoxLayout *layout = new QVBoxLayout(this);

    QLabel *summaryLbl = new QLabel(tr("Scan complete. Scanned %1 processes.").arg(results.size()));
    summaryLbl->setStyleSheet(QString("font-size: 16px; font-weight: bold; color: %1; margin-bottom: 10px;").arg(C("text_primary")));
    layout->addWidget(summaryLbl);

    m_table = new QTableWidget(0, 3);
    m_table->setHorizontalHeaderLabels({tr("Process"), tr("PID"), tr("Status")});
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    m_table->setStyleSheet(QString(
        "QTableWidget { background-color: %1; gridline-color: %2; border: 1px solid %2; }"
        "QHeaderView::section { background-color: %3; color: %4; padding: 6px; font-weight: bold; }"
        "QTableWidget::item { color: %4; padding: 4px; }"
    ).arg(C("bg_secondary"), C("border"), C("bg_tertiary"), C("text_primary")));

    for (const auto &res : results) {
        int row = m_table->rowCount();
        m_table->insertRow(row);
        m_table->setItem(row, 0, new QTableWidgetItem(res.path));
        m_table->setItem(row, 1, new QTableWidgetItem(QString::number(res.pid)));

        QTableWidgetItem *statusItem = new QTableWidgetItem(res.isClean ? tr("CLEAN") : res.threatName);
        if (!res.isClean)
            statusItem->setForeground(QBrush(QColor(C("danger"))));
        else
            statusItem->setForeground(QBrush(QColor(C("success"))));

        m_table->setItem(row, 2, statusItem);
    }

    connect(m_table, &QTableWidget::cellDoubleClicked, this,
            [this](int row, int) {
              if (row < 0 || row >= m_results.size())
                return;
              const auto &r = m_results[row];
              QVector<QPair<QString, QString>> fields = {
                  {tr("Process"), r.path},
                  {tr("PID"), QString::number(r.pid)},
                  {tr("Status"), r.isClean ? tr("CLEAN") : r.threatName},
                  {tr("Threat Name"), r.isClean ? QString() : r.threatName}};
              DetailDialog dlg(tr("Process Details"), fields, this);
              dlg.exec();
            });
    layout->addWidget(m_table);

    QHBoxLayout *btnLayout = new QHBoxLayout();
    QPushButton *whitelistAllBtn = new QPushButton(tr("Whitelist All Clean"));
    whitelistAllBtn->setObjectName("successBtn");
    QPushButton *terminateAllBtn = new QPushButton(tr("Terminate All Threats"));
    terminateAllBtn->setObjectName("dangerBtn");
    QPushButton *closeBtn = new QPushButton(tr("Close"));
    closeBtn->setObjectName("ghostBtn");

    btnLayout->addWidget(whitelistAllBtn);
    btnLayout->addWidget(terminateAllBtn);
    btnLayout->addStretch();
    btnLayout->addWidget(closeBtn);
    layout->addLayout(btnLayout);

    connect(terminateAllBtn, &QPushButton::clicked, this, &ScanSummaryDialog::onTerminateAll);
    connect(whitelistAllBtn, &QPushButton::clicked, this, &ScanSummaryDialog::onWhitelistAll);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
}

void ScanSummaryDialog::onTerminateAll() {
    for (const auto &res : m_results) {
        if (!res.isClean && res.pid > 0) {
            ProcessMonitor::terminateProcess(res.pid);
        }
    }
    accept();
}

void ScanSummaryDialog::onWhitelistAll() {
    for (const auto &res : m_results) {
        if (res.isClean) {
            WhitelistManager::instance().addPath(res.path);
        }
    }
    accept();
}
