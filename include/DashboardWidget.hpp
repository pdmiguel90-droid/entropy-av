// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef DASHBOARDWIDGET_HPP
#define DASHBOARDWIDGET_HPP

#include <QMap>
#include <QPainter>
#include <QPixmap>
#include <QVector>
#include <QWidget>

struct ThreatData {
  QString name;
  int count;
  QString date;
};

class DashboardWidget : public QWidget {
  Q_OBJECT
public:
  explicit DashboardWidget(QWidget *parent = nullptr);

  void updateData();
  void setChartsVisible(bool visible);
  bool isChartsVisible() const { return chartsVisible; }

protected:
  void paintEvent(QPaintEvent *event) override;
  void resizeEvent(QResizeEvent *event) override;

private:
  void drawTechBackground(QPainter &p);
  void drawThreatTimeline(QPainter &p);
  void drawTopThreats(QPainter &p);
  void invalidateBackgroundCache();

  // Data
  QVector<int> timelineData;     // Threats per day (last 30 days)
  QMap<QString, int> topThreats; // Virus name -> count
  int totalScans;
  int totalThreats;
  double protectionRate;
  bool chartsVisible;

  // Cached background pixmap to avoid redrawing every frame
  QPixmap m_backgroundCache;
  bool m_backgroundCacheValid;
};

#endif // DASHBOARDWIDGET_HPP
