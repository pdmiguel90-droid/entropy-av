// SPDX-License-Identifier: GPL-3.0-or-later

#include "ScanResultDialog.hpp"
#include "DetailDialog.hpp"
#include "ThemeManager.hpp"
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

ScanResultDialog::ScanResultDialog(const QList<ThreatInfo> &threats,
                                   QWidget *parent)
    : QDialog(parent), m_threats(threats) {
  setWindowTitle(tr("Scan Results - Threats Detected"));
  resize(600, 400);

  QVBoxLayout *layout = new QVBoxLayout(this);

  auto &tm = ThemeManager::instance();
  QLabel *header = new QLabel(tr("The following threats were detected:"));
  header->setStyleSheet(QString("font-weight: bold; font-size: 14px; color: %1;")
                            .arg(tm.color("danger")));
  layout->addWidget(header);

  table = new QTableWidget(this);
  table->setColumnCount(3);
  table->setHorizontalHeaderLabels(
      {tr("Threat Name"), tr("File Path"), tr("Detection Source")});
  table->horizontalHeader()->setSectionResizeMode(
      0, QHeaderView::ResizeToContents);
  table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
  table->horizontalHeader()->setSectionResizeMode(
      2, QHeaderView::ResizeToContents);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  layout->addWidget(table);

  for (const auto &t : threats) {
    int row = table->rowCount();
    table->insertRow(row);
    table->setItem(row, 0, new QTableWidgetItem(t.name));
    table->setItem(row, 1, new QTableWidgetItem(t.path));
    table->setItem(row, 2, new QTableWidgetItem(t.source));
  }

  connect(table, &QTableWidget::cellDoubleClicked, this,
          [this](int row, int) {
            if (row < 0 || row >= m_threats.size())
              return;
            const auto &t = m_threats[row];
            QVector<QPair<QString, QString>> fields = {
                {tr("Threat Name"), t.name},
                {tr("File Path"), t.path},
                {tr("Detection Source"), t.source}};
            DetailDialog dlg(tr("Threat Details"), fields, this);
            dlg.exec();
          });

  QHBoxLayout *btnLayout = new QHBoxLayout();
  QPushButton *sandboxBtn = new QPushButton(tr("Run in Sandbox"), this);
  sandboxBtn->setObjectName("warningBtn");
  QPushButton *quarantineBtn = new QPushButton(tr("Quarantine All"), this);
  quarantineBtn->setObjectName("successBtn");
  QPushButton *deleteBtn = new QPushButton(tr("Delete All"), this);
  deleteBtn->setObjectName("dangerBtn");
  QPushButton *ignoreBtn = new QPushButton(tr("Ignore (Close)"), this);

  btnLayout->addStretch();
  btnLayout->addWidget(sandboxBtn);
  btnLayout->addWidget(quarantineBtn);
  btnLayout->addWidget(deleteBtn);
  btnLayout->addWidget(ignoreBtn);
  layout->addLayout(btnLayout);

  connect(sandboxBtn, &QPushButton::clicked, [this]() {
    selectedAction = SandboxAll;
    accept();
  });

  connect(quarantineBtn, &QPushButton::clicked, [this]() {
    selectedAction = QuarantineAll;
    accept();
  });

  connect(deleteBtn, &QPushButton::clicked, [this]() {
    selectedAction = DeleteAll;
    accept();
  });

  connect(ignoreBtn, &QPushButton::clicked, this, &QDialog::reject);
}

QStringList ScanResultDialog::getSandboxPaths() const {
  QStringList paths;
  for (const auto &t : m_threats)
    paths << t.path;
  return paths;
}
