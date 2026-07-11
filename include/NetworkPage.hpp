// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef NETWORKPAGE_HPP
#define NETWORKPAGE_HPP

#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QWidget>

#include "NetworkMonitor.hpp"

namespace Ui {
class NetworkPage;
}

class NetworkPage : public QWidget {
  Q_OBJECT

public:
  explicit NetworkPage(QWidget *parent = nullptr);
  ~NetworkPage();
  void reloadTheme();

private slots:
  void onConnectionsUpdated(const QList<NetworkConnection> &connections);

private:
  void applyFilters();
  void refreshSummary();
  QString adjustColor(const QString &hex, double factor);
  bool isSuspicious(const NetworkConnection &conn);
  bool isWhitelisted(const QString &processName);
  void toggleWhitelist(const QString &processName);
  void setupTable();
  void buildUi();

  Ui::NetworkPage *ui;
  QTableWidget *m_table = nullptr;
  QLabel *m_totalVal = nullptr, *m_tcpVal = nullptr;
  QLabel *m_udpVal = nullptr, *m_ipVal = nullptr;
  QComboBox *m_protoFilter = nullptr;
  QComboBox *m_stateFilter = nullptr;
  QLineEdit *m_searchFilter = nullptr;
  QPushButton *m_refreshBtn = nullptr;
  QLabel *m_statusLabel = nullptr;
  QTimer *m_refreshTimer = nullptr;

  QList<NetworkConnection> m_allConnections;
};

#endif
