// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef DASHBOARDPAGE_HPP
#define DASHBOARDPAGE_HPP

#include <QMap>
#include <QTimer>
#include <QWidget>

class QLabel;
class QVBoxLayout;
class QHBoxLayout;

namespace Ui {
class DashboardPage;
}

class DashboardPage : public QWidget {
  Q_OBJECT

public:
  explicit DashboardPage(QWidget *parent = nullptr);
  ~DashboardPage();

  void updateStats(int definitionCount = 0);
  void setProtectionStatus(bool secure);
  void setStatusColor(const QString &color);
  void addActivityPoint(int count);
signals:
  void requestFix();
  void requestQuickScan();
  void requestUpdateDB();
  void requestShowExtHelp(const QString &browser);

public:
  void refreshDashboard();
  void refreshShields();
  void reloadTheme();

private:
  static QString adjustColor(const QString &hex, double factor);
  void updateProtectionScore();
  void updateCardValues();
  void updateCloudStatus();
  void updateUpdateBanner();
  void refreshAddonStats();
  void refreshStatusAndShields();

  Ui::DashboardPage *ui;
  QTimer *m_refreshTimer = nullptr;
  QTimer *m_statusTimer = nullptr;
  QHBoxLayout *m_shieldLayout = nullptr;
  bool m_dataLoaded;
  struct CardDef { QString key; QString title; QLabel *val = nullptr; QLabel *ttl = nullptr; };
  QLabel *m_updateBanner = nullptr;
  QVector<CardDef> m_cards;
  QMap<QString, QLabel*> m_sectionHeaders;
};

#endif
