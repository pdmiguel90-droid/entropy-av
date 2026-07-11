// SPDX-License-Identifier: GPL-3.0-or-later

#include "NetworkPage.hpp"
#include "NetworkMonitor.hpp"
#include "SettingsManager.hpp"
#include "ThemeManager.hpp"
#include "StyledDialog.hpp"
#include "ui_NetworkPage.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMenu>
#include <QPainter>
#include <QPixmap>
#include <QProcess>
#include <QSvgRenderer>
#include <QVBoxLayout>

static QPixmap loadSvg(const QString &path, int size) {
  QSvgRenderer r(path);
  QPixmap pm(size, size);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  r.render(&p);
  p.end();
  return pm;
}

static bool isLocalAddress(const QString &addr) {
  if (addr == "127.0.0.1" || addr == "::1" || addr == "0.0.0.0" || addr == "*")
    return true;
  if (addr.startsWith("192.168.")) return true;
  if (addr.startsWith("10.")) return true;
  if (addr.startsWith("172.")) {
    int second = addr.mid(4).section('.', 0, 0).toInt();
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

static bool isKnownDns(const QString &addr) {
  return addr == "8.8.8.8" || addr == "8.8.4.4" ||
         addr == "1.1.1.1" || addr == "1.0.0.1" ||
         addr == "208.67.222.222" || addr == "208.67.220.220";
}

static int maliciousPortScore(const QString &portStr) {
  bool ok;
  int port = portStr.toInt(&ok);
  if (!ok) return 0;
  switch (port) {
  case 23:   return 3; // Telnet
  case 135:  return 2; // RPC
  case 137: case 138: case 139: return 2; // NETBIOS
  case 445:  return 2; // SMB
  case 3389: return 2; // RDP
  case 5900: case 5901: return 2; // VNC
  case 4444: return 3; // Metasploit
  case 31337: return 3; // Back Orifice
  default:
    if (port >= 6660 && port <= 6669) return 2; // IRC
    return 0;
  }
}

NetworkPage::NetworkPage(QWidget *parent)
    : QWidget(parent), ui(new Ui::NetworkPage) {
  ui->setupUi(this);
  buildUi();
}

NetworkPage::~NetworkPage() { delete ui; }

void NetworkPage::buildUi() {
  auto &tm = ThemeManager::instance();
  const QString accent = tm.color("accent");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString textMuted = tm.color("text_muted");
  const QString success = tm.color("success");
  const QString danger = tm.color("danger");
  const QString warningClr = tm.color("warning");
  const QString cardBg = tm.color("bg_secondary");
  const QString border = tm.color("border");

  auto *mainLay = qobject_cast<QVBoxLayout *>(layout());
  if (!mainLay) return;
  mainLay->setContentsMargins(0, 0, 0, 0);
  mainLay->setSpacing(8);

  // ── Header ──
  QWidget *headerW = new QWidget();
  QHBoxLayout *headerL = new QHBoxLayout(headerW);
  headerL->setContentsMargins(0, 0, 0, 0);

  QLabel *titleLbl = new QLabel(tr("Network"));
  titleLbl->setObjectName("netTitle");
  titleLbl->setStyleSheet(
      QString("font-size: 22px; font-weight: 800; color: %1;").arg(text));
  headerL->addWidget(titleLbl);
  headerL->addStretch();

  m_refreshBtn = new QPushButton();
  m_refreshBtn->setIcon(QIcon(loadSvg(":/icons/globe.svg", 18)));
  m_refreshBtn->setText(tr(" Refresh"));
  m_refreshBtn->setCursor(Qt::PointingHandCursor);
  m_refreshBtn->setStyleSheet(
      QString("QPushButton { background: transparent; border: 1px solid %1; "
              "border-radius: 8px; padding: 6px 14px; font-size: 12px; "
              "font-weight: 600; color: %1; }"
              "QPushButton:hover { background: %2; }")
          .arg(accent, adjustColor(border, 0.2)));
  connect(m_refreshBtn, &QPushButton::clicked, this, [this]() {
    NetworkMonitor::instance().refreshConnections();
  });
  headerL->addWidget(m_refreshBtn);

  mainLay->addWidget(headerW);

  // ── Summary cards ──
  QWidget *sumCard = new QWidget();
  sumCard->setObjectName("netSumCard");
  sumCard->setStyleSheet(
      QString("background: %1; border-radius: 10px;")
          .arg(adjustColor(cardBg, 0.15)));
  QHBoxLayout *sumL = new QHBoxLayout(sumCard);
  sumL->setContentsMargins(16, 10, 16, 10);
  sumL->setSpacing(24);

  auto sumTile = [&](const QString &label, QLabel *&valLbl,
                      const QString &clr) {
    QWidget *w = new QWidget();
    w->setStyleSheet(
        QString("background: transparent; border-left: 3px solid %1; "
                "padding-left: 10px;").arg(clr));
    QVBoxLayout *l = new QVBoxLayout(w);
    l->setContentsMargins(0, 0, 0, 0);
    l->setSpacing(2);
    valLbl = new QLabel("0");
    valLbl->setStyleSheet(
        QString("font-size: 22px; font-weight: 800; color: %1; "
                "background: transparent;").arg(clr));
    QLabel *lb = new QLabel(label);
    lb->setStyleSheet(
        QString("font-size: 10px; font-weight: 700; color: %1; "
                "letter-spacing: 1px; background: transparent;").arg(textMuted));
    l->addWidget(valLbl);
    l->addWidget(lb);
    sumL->addWidget(w);
  };

  sumTile(tr("TOTAL"),    m_totalVal, accent);
  sumTile(tr("TCP"),      m_tcpVal,   success);
  sumTile(tr("UDP"),      m_udpVal,   warningClr);
  sumTile(tr("REMOTE IPS"), m_ipVal,  text);
  sumL->addStretch();
  mainLay->addWidget(sumCard);

  // ── Filter bar ──
  QWidget *filterW = new QWidget();
  filterW->setObjectName("netFilterBar");
  filterW->setStyleSheet(
      QString("background: %1; border-radius: 8px;")
          .arg(adjustColor(cardBg, 0.15)));
  QHBoxLayout *filterL = new QHBoxLayout(filterW);
  filterL->setContentsMargins(12, 6, 12, 6);
  filterL->setSpacing(8);

  QLabel *protoLbl = new QLabel(tr("Proto:"));
  protoLbl->setStyleSheet(
      QString("font-size: 12px; font-weight: 600; color: %1; "
              "background: transparent;").arg(textSec));
  filterL->addWidget(protoLbl);

  m_protoFilter = new QComboBox();
  m_protoFilter->addItems({tr("All"), "TCP", "UDP"});
  m_protoFilter->setStyleSheet(
      QString("QComboBox { background: transparent; border: 1px solid %1; "
              "border-radius: 6px; padding: 4px 10px; font-size: 12px; "
              "color: %2; min-width: 80px; }"
              "QComboBox::drop-down { border: none; }"
              "QComboBox:hover { border-color: %3; }")
          .arg(border, text, accent));
  connect(m_protoFilter, &QComboBox::currentIndexChanged,
          this, &NetworkPage::applyFilters);
  filterL->addWidget(m_protoFilter);

  QLabel *stateLbl = new QLabel(tr("State:"));
  stateLbl->setStyleSheet(
      QString("font-size: 12px; font-weight: 600; color: %1; "
              "background: transparent;").arg(textSec));
  filterL->addWidget(stateLbl);

  m_stateFilter = new QComboBox();
  m_stateFilter->addItems({tr("All"), "ESTAB", "LISTEN",
                           "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT"});
  m_stateFilter->setStyleSheet(m_protoFilter->styleSheet());
  connect(m_stateFilter, &QComboBox::currentIndexChanged,
          this, &NetworkPage::applyFilters);
  filterL->addWidget(m_stateFilter);

  filterL->addSpacing(12);

  QLabel *searchIcon = new QLabel();
  searchIcon->setPixmap(loadSvg(":/icons/scan.svg", 14));
  searchIcon->setStyleSheet("background: transparent;");
  filterL->addWidget(searchIcon);

  m_searchFilter = new QLineEdit();
  m_searchFilter->setPlaceholderText(tr("Search process, IP or port..."));
  m_searchFilter->setStyleSheet(
      QString("QLineEdit { background: transparent; border: 1px solid %1; "
              "border-radius: 6px; padding: 4px 10px; font-size: 12px; "
              "color: %2; }"
              "QLineEdit:focus { border-color: %3; }")
          .arg(border, text, accent));
  connect(m_searchFilter, &QLineEdit::textChanged,
          this, &NetworkPage::applyFilters);
  filterL->addWidget(m_searchFilter, 1);

  mainLay->addWidget(filterW);

  // ── Anomaly alerts panel ──
  QWidget *alertPanel = new QWidget();
  alertPanel->setObjectName("netAlertPanel");
  alertPanel->setStyleSheet(
      QString("background: %1; border-radius: 8px; border-left: 4px solid %2;")
          .arg(adjustColor(cardBg, 0.15), danger));
  QVBoxLayout *alertL = new QVBoxLayout(alertPanel);
  alertL->setContentsMargins(12, 8, 12, 8);
  alertL->setSpacing(6);

  QLabel *alertTitle = new QLabel(tr("⚠ Network Anomalies"));
  alertTitle->setStyleSheet(
      QString("font-size: 13px; font-weight: 700; color: %1; background: transparent;")
          .arg(danger));
  alertL->addWidget(alertTitle);

  QLabel *alertBody = new QLabel(tr("No recent anomalies."));
  alertBody->setObjectName("netAlertBody");
  alertBody->setWordWrap(true);
  alertBody->setStyleSheet(
      QString("font-size: 11px; color: %1; background: transparent; padding: 4px 0;")
          .arg(textSec));
  alertL->addWidget(alertBody);

  QHBoxLayout *alertBtnL = new QHBoxLayout();
  alertBtnL->setContentsMargins(0, 0, 0, 0);

  QPushButton *markSafeBtn = new QPushButton(tr("Mark Process as Safe"));
  markSafeBtn->setObjectName("netMarkSafeBtn");
  markSafeBtn->setVisible(false);
  markSafeBtn->setCursor(Qt::PointingHandCursor);
  markSafeBtn->setStyleSheet(
      QString("QPushButton { background: transparent; color: %1; border: 1px solid %1; "
              "border-radius: 6px; padding: 4px 14px; font-size: 11px; font-weight: 600; }"
              "QPushButton:hover { background: %2; }")
          .arg(success, adjustColor(success, 0.85)));
  alertBtnL->addWidget(markSafeBtn);

  QPushButton *dismissBtn = new QPushButton(tr("Dismiss"));
  dismissBtn->setCursor(Qt::PointingHandCursor);
  dismissBtn->setStyleSheet(
      QString("QPushButton { background: transparent; color: %1; border: none; "
              "border-radius: 6px; padding: 4px 14px; font-size: 11px; font-weight: 600; }"
              "QPushButton:hover { color: %2; }")
          .arg(textMuted, text));
  connect(dismissBtn, &QPushButton::clicked, this, [alertPanel]() {
    alertPanel->hide();
  });
  alertBtnL->addWidget(dismissBtn);
  alertBtnL->addStretch();

  alertL->addLayout(alertBtnL);
  alertPanel->hide(); // hidden until first alert
  mainLay->addWidget(alertPanel);

  // Connect anomaly signals
  connect(&NetworkMonitor::instance(), &NetworkMonitor::anomalyDetected,
          this, [this, alertPanel, alertBody, markSafeBtn, danger, textSec, success](const AnomalyAlert &alert) {
    // Show alert panel
    alertPanel->show();

    // Build description
    QString typeStr;
    switch (alert.type) {
    case AnomalyAlert::UnexpectedProcess:       typeStr = tr("Unknown Process"); break;
    case AnomalyAlert::UnknownRemoteIp:         typeStr = tr("New Remote IP"); break;
    case AnomalyAlert::ExcessiveConnections:    typeStr = tr("Excessive Connections"); break;
    case AnomalyAlert::SuspiciousPort:          typeStr = tr("Suspicious Port"); break;
    case AnomalyAlert::CloudVerifiedMalicious:  typeStr = tr("VERIFIED MALICIOUS"); break;
    }

    QString color = alert.type == AnomalyAlert::CloudVerifiedMalicious ? danger : textSec;
    alertBody->setText(QString("<span style='color:%1;font-weight:700;'>[%2]</span> %3")
                           .arg(color, typeStr, alert.description.toHtmlEscaped()));
    alertBody->setTextFormat(Qt::RichText);

    // Mark as Safe button
    markSafeBtn->setVisible(
        alert.type != AnomalyAlert::CloudVerifiedMalicious &&
        !NetworkMonitor::instance().isWhitelisted(alert.processName));
    markSafeBtn->disconnect();
    connect(markSafeBtn, &QPushButton::clicked, this, [this, alert, alertPanel]() {
      NetworkMonitor::instance().whitelistProcess(alert.processName);
      toggleWhitelist(alert.processName);
      alertPanel->hide();
      StyledDialog::information(this, tr("Process Whitelisted"),
          tr("'%1' has been added to the trusted processes list.\n"
             "Future connections from this process will not trigger alerts.")
              .arg(alert.processName));
    });
  });

  // ── Table ──
  m_table = new QTableWidget(0, 8);
  m_table->setObjectName("netTable");
  m_table->verticalHeader()->hide();
  m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
  m_table->setSelectionMode(QAbstractItemView::SingleSelection);
  m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  m_table->setShowGrid(false);
  m_table->setAlternatingRowColors(true);
  m_table->setStyleSheet(
      QString("QTableWidget { background: %1; "
              "border-radius: 8px; gridline-color: transparent; "
              "font-size: 12px; color: %3; }"
              "QTableWidget::item { padding: 4px 8px; }"
              "QTableWidget::item:selected { "
              "  background: %4; color: %5; }"
              "QHeaderView::section { background: transparent; "
              "  color: %6; font-weight: 700; font-size: 11px; "
              "  padding: 6px 8px; border: none; "
              "  border-bottom: 1px solid %2; }"
              "QTableWidget::item:alternate { background: %7; }")
          .arg(cardBg, border, text, adjustColor(accent, 0.3), text,
               textMuted, adjustColor(cardBg, 0.2)));

  m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
  m_table->horizontalHeader()->setStretchLastSection(true);
  m_table->setColumnWidth(0, 180);
  m_table->setColumnWidth(1, 60);
  m_table->setColumnWidth(2, 120);
  m_table->setColumnWidth(3, 55);
  m_table->setColumnWidth(4, 130);
  m_table->setColumnWidth(5, 55);
  m_table->setColumnWidth(6, 90);

  m_table->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(m_table, &QWidget::customContextMenuRequested,
          this, [this](const QPoint &pos) {
    int row = m_table->rowAt(pos.y());
    if (row < 0) return;
    auto *procItem = m_table->item(row, 0);
    if (!procItem) return;
    QString procName = procItem->data(Qt::UserRole).toString();
    int pid = procItem->data(Qt::UserRole + 1).toInt();

    QMenu menu(this);
    auto &ctm = ThemeManager::instance();
    menu.setStyleSheet(
        QString("QMenu { background: %1; padding: 4px; }"
                "QMenu::item { padding: 6px 20px; color: %2; "
                "font-size: 12px; }"
                "QMenu::item:selected { background: %3; }")
            .arg(ctm.color("bg_secondary"),
                 ctm.color("text_secondary"), adjustColor(ctm.color("border"), 0.3)));

    QAction *copyAct = menu.addAction(tr("Copy Details"));
    connect(copyAct, &QAction::triggered, this, [this, row]() {
      QStringList parts;
      for (int c = 0; c < m_table->columnCount(); ++c) {
        auto *it = m_table->item(row, c);
        if (it) parts << it->text();
      }
      QApplication::clipboard()->setText(parts.join("\t"));
    });

    bool wl = isWhitelisted(procName);
    QAction *wlAct = menu.addAction(
        wl ? tr("Remove from Whitelist") : tr("Whitelist Process"));
    connect(wlAct, &QAction::triggered, this, [this, procName]() {
      toggleWhitelist(procName);
    });

    if (pid > 0) {
      menu.addSeparator();
      QAction *killAct = menu.addAction(tr("Kill Process (PID %1)").arg(pid));
      killAct->setIcon(QIcon(loadSvg(":/icons/shield_warn.svg", 14)));
      connect(killAct, &QAction::triggered, this, [pid]() {
        QProcess::startDetached("kill", {"-9", QString::number(pid)});
      });
    }

    menu.exec(m_table->viewport()->mapToGlobal(pos));
  });

  setupTable();
  mainLay->addWidget(m_table, 1);

  // ── Status bar ──
  QWidget *statusW = new QWidget();
  statusW->setStyleSheet("background: transparent;");
  QHBoxLayout *statusL = new QHBoxLayout(statusW);
  statusL->setContentsMargins(4, 0, 4, 0);

  m_statusLabel = new QLabel(tr("Waiting for data..."));
  m_statusLabel->setStyleSheet(
      QString("font-size: 11px; color: %1; background: transparent;")
          .arg(textMuted));
  statusL->addWidget(m_statusLabel);
  statusL->addStretch();

  QLabel *autoLbl = new QLabel(tr("Auto-refresh: 2000ms"));
  autoLbl->setStyleSheet(
      QString("font-size: 11px; color: %1; background: transparent;")
          .arg(textMuted));
  statusL->addWidget(autoLbl);

  mainLay->addWidget(statusW);

  // ── Connections ──
  connect(&NetworkMonitor::instance(), &NetworkMonitor::connectionsUpdated,
          this, &NetworkPage::onConnectionsUpdated);
  NetworkMonitor::instance().startMonitoring(2000);
}

void NetworkPage::setupTable() {
  QStringList headers;
  headers << tr("Process (PID") << tr("Proto") << tr("Local Address")
          << tr("Port") << tr("Remote Address") << tr("Port") << tr("State")
          << tr("Info");
  m_table->setColumnCount(headers.size());
  m_table->setHorizontalHeaderLabels(headers);
}

void NetworkPage::onConnectionsUpdated(
    const QList<NetworkConnection> &connections) {
  m_allConnections = connections;
  applyFilters();
  m_statusLabel->setText(
      tr("Last updated: %1 ago")
          .arg(QDateTime::currentDateTime().toString("HH:mm:ss")));
}

void NetworkPage::applyFilters() {
  if (!m_table) return;
  m_table->setRowCount(0);

  QString protoFilter = m_protoFilter->currentText();
  QString stateFilter = m_stateFilter->currentText();
  QString searchText = m_searchFilter->text().toLower();

  int tcpCount = 0, udpCount = 0;
  QSet<QString> remoteIps;

  for (const auto &conn : m_allConnections) {
    if (protoFilter != tr("All") && !conn.protocol.contains(protoFilter, Qt::CaseInsensitive))
      continue;
    if (stateFilter != tr("All") && conn.state != stateFilter)
      continue;
    if (!searchText.isEmpty()) {
      bool match = conn.processName.toLower().contains(searchText) ||
                   conn.localAddress.contains(searchText) ||
                   conn.localPort.contains(searchText) ||
                   conn.remoteAddress.contains(searchText) ||
                   conn.remotePort.contains(searchText) ||
                   conn.state.contains(searchText, Qt::CaseInsensitive);
      if (!match) continue;
    }

    if (conn.protocol.contains("tcp", Qt::CaseInsensitive)) tcpCount++;
    else if (conn.protocol.contains("udp", Qt::CaseInsensitive)) udpCount++;
    if (!conn.remoteAddress.isEmpty() && !isLocalAddress(conn.remoteAddress))
      remoteIps.insert(conn.remoteAddress);

    int row = m_table->rowCount();
    m_table->insertRow(row);

    QString procStr = QString("%1 (%2)").arg(conn.processName).arg(conn.pid);
    auto *procItem = new QTableWidgetItem(procStr);
    procItem->setData(Qt::UserRole, conn.processName);
    procItem->setData(Qt::UserRole + 1, conn.pid);
    m_table->setItem(row, 0, procItem);
    m_table->setItem(row, 1, new QTableWidgetItem(conn.protocol.toUpper()));
    m_table->setItem(row, 2, new QTableWidgetItem(conn.localAddress));
    m_table->setItem(row, 3, new QTableWidgetItem(conn.localPort));
    m_table->setItem(row, 4, new QTableWidgetItem(conn.remoteAddress));
    m_table->setItem(row, 5, new QTableWidgetItem(conn.remotePort));
    m_table->setItem(row, 6, new QTableWidgetItem(conn.state));

    // Info column: threat/whitelist classification
    QString info;
    auto &tm = ThemeManager::instance();
    QString bgColor = "transparent";
    QString textColor;

    bool susp = isSuspicious(conn);
    bool wl = isWhitelisted(conn.processName);
    bool local = isLocalAddress(conn.remoteAddress);
    bool dns = isKnownDns(conn.remoteAddress);

    if (susp) {
      info = tr("Suspicious");
      textColor = tm.color("danger");
    } else if (wl) {
      info = tr("Trusted");
      textColor = tm.color("success");
    } else if (dns) {
      info = tr("DNS");
      textColor = tm.color("text_secondary");
    } else if (local) {
      info = tr("Local");
      textColor = tm.color("text_muted");
    }
    auto *infoItem = new QTableWidgetItem(info);
    if (!textColor.isEmpty()) infoItem->setForeground(QColor(textColor));
    m_table->setItem(row, 7, infoItem);

    // Row background for suspicious
    if (susp) {
      QColor dangerBg(tm.color("danger"));
      dangerBg.setAlpha(25);
      for (int c = 0; c < m_table->columnCount(); ++c) {
        auto *it = m_table->item(row, c);
        if (it) it->setBackground(dangerBg);
      }
    }
  }

  refreshSummary();
}

void NetworkPage::refreshSummary() {
    int tcpCount = 0, udpCount = 0;
    QSet<QString> remoteIps;
    for (const auto &conn : m_allConnections) {
        if (conn.protocol == "tcp") tcpCount++;
        else if (conn.protocol == "udp") udpCount++;
        if (!conn.remoteAddress.isEmpty() && conn.remoteAddress != "*")
            remoteIps.insert(conn.remoteAddress);
    }
    if (m_totalVal) m_totalVal->setText(QString::number(m_allConnections.size()));
    if (m_tcpVal) m_tcpVal->setText(QString::number(tcpCount));
    if (m_udpVal) m_udpVal->setText(QString::number(udpCount));
    if (m_ipVal) m_ipVal->setText(QString::number(remoteIps.size()));
}

bool NetworkPage::isSuspicious(const NetworkConnection &conn) {
  if (isWhitelisted(conn.processName)) return false;
  if (conn.remoteAddress.isEmpty() || conn.remoteAddress == "*") return false;
  if (isLocalAddress(conn.remoteAddress)) return false;
  if (isKnownDns(conn.remoteAddress)) return false;

  int portScore = maliciousPortScore(conn.remotePort);
  if (portScore >= 2) return true;

  // External SSH is suspicious
  if (conn.remotePort == "22" && conn.protocol == "tcp") return true;

  return false;
}

bool NetworkPage::isWhitelisted(const QString &processName) {
  QStringList wl = SettingsManager::instance()
                       .getValue("network_whitelist", QStringList())
                       .toStringList();
  return wl.contains(processName);
}

void NetworkPage::toggleWhitelist(const QString &processName) {
  auto &s = SettingsManager::instance();
  QStringList wl = s.getValue("network_whitelist", QStringList()).toStringList();
  if (wl.contains(processName)) {
    wl.removeAll(processName);
    NetworkMonitor::instance().unwhitelistProcess(processName);
  } else {
    wl.append(processName);
    NetworkMonitor::instance().whitelistProcess(processName);
  }
  s.setValue("network_whitelist", wl);
  applyFilters();
}

QString NetworkPage::adjustColor(const QString &hex, double factor) {
  QColor c(hex);
  if (!c.isValid()) return hex;
  int r = qBound(0, c.red() + static_cast<int>(c.red() * factor), 255);
  int g = qBound(0, c.green() + static_cast<int>(c.green() * factor), 255);
  int b = qBound(0, c.blue() + static_cast<int>(c.blue() * factor), 255);
  return QColor(r, g, b).name();
}

void NetworkPage::reloadTheme() {
  auto &tm = ThemeManager::instance();
  auto adj = [&](const QString &h) { return adjustColor(h, 0.15); };
  auto C = [&](const QString &k) { return tm.color(k); };
  const QString accent = C("accent");
  const QString text = C("text_primary");
  const QString textSec = C("text_secondary");
  const QString textMuted = C("text_muted");
  const QString success = C("success");
  const QString danger = C("danger");
  const QString warningClr = C("warning");
  const QString cardBg = C("bg_secondary");
  const QString border = C("border");

  // Title
  auto *titleLbl = findChild<QLabel *>("netTitle");
  if (titleLbl) titleLbl->setStyleSheet(
      QString("font-size: 22px; font-weight: 800; color: %1;").arg(text));

  // Refresh button
  m_refreshBtn->setStyleSheet(
      QString("QPushButton { background: transparent; border: 1px solid %1; "
              "border-radius: 8px; padding: 6px 14px; font-size: 12px; "
              "font-weight: 600; color: %1; }"
              "QPushButton:hover { background: %2; }")
          .arg(accent, adj(border)));

  // Summary card
  auto *sumCard = findChild<QWidget *>("netSumCard");
  if (sumCard) sumCard->setStyleSheet(
      QString("background: %1; border-radius: 10px;").arg(adj(cardBg)));

  // Summary tiles (find QLabels inside sumCard)
  if (sumCard) {
    auto labels = sumCard->findChildren<QLabel *>();
    for (auto *lbl : labels) {
      QString cur = lbl->styleSheet();
      if (cur.contains("font-size: 22px")) {
        // Value label — determine color from text or keep current
        if (lbl == m_totalVal) lbl->setStyleSheet(
            QString("font-size: 22px; font-weight: 800; color: %1; background: transparent;").arg(accent));
        else if (lbl == m_tcpVal) lbl->setStyleSheet(
            QString("font-size: 22px; font-weight: 800; color: %1; background: transparent;").arg(success));
        else if (lbl == m_udpVal) lbl->setStyleSheet(
            QString("font-size: 22px; font-weight: 800; color: %1; background: transparent;").arg(warningClr));
      } else if (cur.contains("letter-spacing")) {
        lbl->setStyleSheet(
            QString("font-size: 10px; font-weight: 700; color: %1; letter-spacing: 1px; background: transparent;").arg(textMuted));
      }
    }
  }

  // Filter bar
  auto *filterW = findChild<QWidget *>("netFilterBar");
  if (filterW) filterW->setStyleSheet(
      QString("background: %1; border-radius: 8px;").arg(adj(cardBg)));

  // Combos
  QString cbSS = QString(
      "QComboBox { background: transparent; border: 1px solid %1; "
      "border-radius: 6px; padding: 4px 10px; font-size: 12px; "
      "color: %2; min-width: 80px; }"
      "QComboBox::drop-down { border: none; }"
      "QComboBox:hover { border-color: %3; }"
  ).arg(border, text, accent);
  m_protoFilter->setStyleSheet(cbSS);
  m_stateFilter->setStyleSheet(cbSS);

  // Search
  m_searchFilter->setStyleSheet(
      QString("QLineEdit { background: transparent; border: 1px solid %1; "
              "border-radius: 6px; padding: 4px 10px; font-size: 12px; "
              "color: %2; }"
              "QLineEdit:focus { border-color: %3; }")
          .arg(border, text, accent));

  // Table
  m_table->setStyleSheet(
      QString("QTableWidget { background: %1; "
              "border-radius: 8px; gridline-color: transparent; "
              "font-size: 12px; color: %3; }"
              "QTableWidget::item { padding: 4px 8px; }"
              "QTableWidget::item:selected { "
              "  background: %4; color: %5; }"
              "QHeaderView::section { background: transparent; "
              "  color: %6; font-weight: 700; font-size: 11px; "
              "  padding: 6px 8px; border: none; "
              "  border-bottom: 1px solid %2; }"
              "QTableWidget::item:alternate { background: %7; }")
          .arg(cardBg, border, text, adj(accent), text,
               textMuted, adj(cardBg)));
}
