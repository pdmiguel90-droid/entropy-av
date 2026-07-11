// SPDX-License-Identifier: GPL-3.0-or-later

#include "NotificationManager.hpp"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGraphicsDropShadowEffect>

NotificationManager::NotificationManager(const QString &processPath, const QString &threatName, int pid, QWidget *parent)
    : QDialog(parent), m_path(processPath), m_pid(pid) {
  
  setWindowFlags(Qt::ToolTip | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint);
  setAttribute(Qt::WA_TranslucentBackground);
  
  setStyleSheet(
      "QWidget#container { background-color: #1a252f; border: 1px solid #34495e; border-radius: 12px; } "
      "QLabel { color: #ecf0f1; } "
      "QPushButton { padding: 8px 16px; border-radius: 6px; font-weight: bold; font-size: 11px; } "
      "QPushButton#terminateBtn { background-color: #e74c3c; color: white; } "
      "QPushButton#whitelistBtn { background-color: #2ecc71; color: white; } "
      "QPushButton#ignoreBtn { background-color: #34495e; color: white; } "
  );

  QWidget *container = new QWidget(this);
  container->setObjectName("container");
  QVBoxLayout *mainLayout = new QVBoxLayout(container);
  mainLayout->setContentsMargins(15, 15, 15, 15);

  QLabel *iconLbl = new QLabel("⚠️");
  iconLbl->setStyleSheet("font-size: 24px;");
  
  QLabel *titleLbl = new QLabel(tr("Process Threat Detected"));
  titleLbl->setStyleSheet("font-size: 14px; font-weight: bold; color: #e74c3c;");

  QHBoxLayout *header = new QHBoxLayout();
  header->addWidget(iconLbl);
  header->addWidget(titleLbl);
  header->addStretch();
  mainLayout->addLayout(header);

  QLabel *infoLbl = new QLabel(tr("<b>Threat:</b> %1<br><b>Path:</b> %2").arg(threatName).arg(processPath));
  infoLbl->setWordWrap(true);
  infoLbl->setStyleSheet("font-size: 11px; margin-top: 5px;");
  mainLayout->addWidget(infoLbl);

  QHBoxLayout *btnLayout = new QHBoxLayout();
  btnLayout->setSpacing(10);
  btnLayout->setContentsMargins(0, 10, 0, 0);

  QPushButton *termBtn = new QPushButton(tr("TERMINATE"));
  termBtn->setObjectName("terminateBtn");
  
  QPushButton *whiBtn = new QPushButton(tr("WHITELIST"));
  whiBtn->setObjectName("whitelistBtn");
  
  QPushButton *ignBtn = new QPushButton(tr("IGNORE"));
  ignBtn->setObjectName("ignoreBtn");

  btnLayout->addWidget(termBtn);
  btnLayout->addWidget(whiBtn);
  btnLayout->addWidget(ignBtn);
  mainLayout->addLayout(btnLayout);

  QVBoxLayout *root = new QVBoxLayout(this);
  root->setContentsMargins(10, 10, 10, 10);
  root->addWidget(container);

  QGraphicsDropShadowEffect *shadow = new QGraphicsDropShadowEffect(this);
  shadow->setBlurRadius(15);
  shadow->setOffset(0, 4);
  shadow->setColor(QColor(0, 0, 0, 150));
  container->setGraphicsEffect(shadow);

  connect(termBtn, &QPushButton::clicked, this, &NotificationManager::onTerminateClicked);
  connect(whiBtn, &QPushButton::clicked, this, &NotificationManager::onWhitelistClicked);
  connect(ignBtn, &QPushButton::clicked, this, &NotificationManager::onIgnoreClicked);

  // Position at bottom right
  resize(350, 150);
}

void NotificationManager::onWhitelistClicked() {
  m_action = Whitelist;
  accept();
}

void NotificationManager::onTerminateClicked() {
  m_action = Terminate;
  accept();
}

void NotificationManager::onIgnoreClicked() {
  m_action = Ignore;
  reject();
}
