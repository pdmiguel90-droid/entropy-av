// SPDX-License-Identifier: GPL-3.0-or-later

#include "SandboxPage.hpp"
#include "ThemeManager.hpp"
#include "ui_SandboxPage.h"

#include <QHeaderView>

SandboxPage::SandboxPage(QWidget *parent)
    : QWidget(parent), ui(new Ui::SandboxPage) {
  ui->setupUi(this);
  ui->bannerLabel->hide();

  auto &tm = ThemeManager::instance();

  ui->analysisTable->setColumnCount(4);
  ui->analysisTable->setHorizontalHeaderLabels({
    tr("File"), tr("Date"), tr("Network"), tr("Processes")
  });
  ui->analysisTable->horizontalHeader()->setSectionResizeMode(
    0, QHeaderView::Stretch);
  ui->analysisTable->setSelectionBehavior(QAbstractItemView::SelectRows);
  ui->analysisTable->setSelectionMode(QAbstractItemView::SingleSelection);
  ui->analysisTable->setEditTriggers(QAbstractItemView::NoEditTriggers);

  connect(ui->analysisTable, &QTableWidget::itemSelectionChanged,
          this, &SandboxPage::onSelectionChanged);
}

SandboxPage::~SandboxPage() { delete ui; }

void SandboxPage::addReport(const SandboxReport &report) {
  m_reports.append(report);
  populateTable();
  ui->analysisTable->selectRow(m_reports.size() - 1);
}

void SandboxPage::populateTable() {
  ui->analysisTable->setRowCount(m_reports.size());
  for (int i = 0; i < m_reports.size(); ++i) {
    const auto &r = m_reports[i];
    auto *fileItem = new QTableWidgetItem(
        r.hasError() ? r.fileName + tr(" (Error)") : r.fileName);
    if (r.hasError()) fileItem->setForeground(QColor(ThemeManager::instance().color("danger")));
    ui->analysisTable->setItem(i, 0, fileItem);
    ui->analysisTable->setItem(i, 1,
      new QTableWidgetItem(r.timestamp.toString("yyyy-MM-dd HH:mm")));
    ui->analysisTable->setItem(i, 2,
      new QTableWidgetItem(r.networkAttempts.isEmpty() ? tr("No") : tr("Yes")));
    ui->analysisTable->setItem(i, 3,
      new QTableWidgetItem(QString::number(r.processesSpawned.size())));
  }
}

void SandboxPage::onSelectionChanged() {
  int row = ui->analysisTable->currentRow();
  if (row < 0 || row >= m_reports.size()) {
    ui->reportText->clear();
    return;
  }
  ui->reportText->setPlainText(m_reports[row].summary());
}
