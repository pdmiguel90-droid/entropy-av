// SPDX-License-Identifier: GPL-3.0-or-later

#include "DashboardWidget.hpp"
#include "ScanHistoryManager.hpp"
#include <QDateTime>
#include <QLinearGradient>
#include <QPainterPath>
#include <QRandomGenerator>

DashboardWidget::DashboardWidget(QWidget *parent)
    : QWidget(parent), totalScans(0), totalThreats(0), protectionRate(100.0),
      chartsVisible(true), m_backgroundCache(), m_backgroundCacheValid(false) {
  setMinimumSize(400, 180);
  updateData();
}

void DashboardWidget::updateData() {
  // Get data from history manager
  auto &history = ScanHistoryManager::instance();

  // Get recent scans
  auto scans = history.getRecentScans(30);
  totalScans = scans.size();

  // Get top threats
  topThreats = history.getTopThreats(5);

  // Calculate timeline data (threats per day for last 30 days)
  timelineData.clear();
  timelineData.resize(30, 0);

  auto threats = history.getRecentThreats(30);
  totalThreats = threats.size();

  for (const auto &threat : threats) {
    int daysAgo = threat.timestamp.daysTo(QDateTime::currentDateTime());
    if (daysAgo >= 0 && daysAgo < 30) {
      timelineData[29 - daysAgo]++;
    }
  }

  // Calculate protection rate
  if (totalScans > 0) {
    int cleanScans = 0;
    for (const auto &scan : scans) {
      if (scan.threatsFound == 0)
        cleanScans++;
    }
    protectionRate = (cleanScans * 100.0) / totalScans;
  }

  update();
}

void DashboardWidget::resizeEvent(QResizeEvent *event) {
  QWidget::resizeEvent(event);
  invalidateBackgroundCache();
}

void DashboardWidget::invalidateBackgroundCache() {
  m_backgroundCache = QPixmap();
  m_backgroundCacheValid = false;
}

void DashboardWidget::paintEvent(QPaintEvent *event) {
  Q_UNUSED(event);

  QPainter painter(this);
  painter.setRenderHint(QPainter::Antialiasing);

  // Draw cached background
  if (!m_backgroundCacheValid || m_backgroundCache.isNull()) {
    m_backgroundCache = QPixmap(size());
    m_backgroundCache.fill(Qt::transparent);

    QPainter bgPainter(&m_backgroundCache);
    bgPainter.setRenderHint(QPainter::Antialiasing);
    drawTechBackground(bgPainter);
    m_backgroundCacheValid = true;
  }

  painter.drawPixmap(0, 0, m_backgroundCache);

  // Draw charts
  if (chartsVisible) {
    drawThreatTimeline(painter);
    drawTopThreats(painter);
  }
}

void DashboardWidget::drawTechBackground(QPainter &p) {
  // Subtle matrix-style background
  QStringList chars = {"0", "1", "█", "▓", "▒", "░"};

  p.save();
  p.setOpacity(0.03);
  QFont font("Courier", 8);
  p.setFont(font);
  p.setPen(QColor("#3498db"));

  for (int y = 0; y < height(); y += 25) {
    for (int x = 0; x < width(); x += 20) {
      int idx = QRandomGenerator::global()->bounded(chars.size());
      p.drawText(x, y, chars[idx]);
    }
  }
  p.restore();
}

void DashboardWidget::drawThreatTimeline(QPainter &p) {
  p.save();

  QRect chartRect(20, 190, width() / 2 - 30, 250);

  // Background
  p.fillRect(chartRect, QColor(52, 73, 94, 100));
  p.setPen(QPen(QColor("#7f8c8d"), 1));
  p.drawRect(chartRect);

  // Title
  QFont titleFont2("Noto Sans", 13, QFont::Bold);
  p.setFont(titleFont2);
  p.setPen(Qt::white);
  p.drawText(chartRect.adjusted(10, 5, -10, -230),
             "📈 Threat Timeline (30 Days)");

  if (timelineData.isEmpty()) {
    p.drawText(chartRect, Qt::AlignCenter, "No data available");
    p.restore();
    return;
  }

  // Draw chart
  int maxValue = *std::max_element(timelineData.begin(), timelineData.end());
  if (maxValue == 0)
    maxValue = 1;

  QRect graphRect = chartRect.adjusted(40, 40, -20, -30);

  // Grid lines
  p.setPen(QPen(QColor("#7f8c8d"), 1, Qt::DotLine));
  for (int i = 0; i <= 5; i++) {
    int y = graphRect.top() + (graphRect.height() * i / 5);
    p.drawLine(graphRect.left(), y, graphRect.right(), y);
  }

  // Y-axis labels
  p.setPen(Qt::white);
  QFont smallFont("Noto Sans", 9);
  p.setFont(smallFont);
  for (int i = 0; i <= 5; i++) {
    int value = maxValue - (maxValue * i / 5);
    int y = graphRect.top() + (graphRect.height() * i / 5);
    p.drawText(QRect(chartRect.left() + 5, y - 10, 30, 20),
               Qt::AlignRight | Qt::AlignVCenter, QString::number(value));
  }

  // Draw line chart
  if (timelineData.size() > 1) {
    QPainterPath path;
    float xStep = (float)graphRect.width() / (timelineData.size() - 1);

    for (int i = 0; i < timelineData.size(); i++) {
      float x = graphRect.left() + i * xStep;
      float y = graphRect.bottom() -
                (timelineData[i] * graphRect.height() / maxValue);

      if (i == 0) {
        path.moveTo(x, y);
      } else {
        path.lineTo(x, y);
      }

      // Draw point
      p.setBrush(QColor("#e74c3c"));
      p.setPen(Qt::NoPen);
      p.drawEllipse(QPointF(x, y), 3, 3);
    }

    // Draw line
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(QColor("#3498db"), 2));
    p.drawPath(path);
  }

  p.restore();
}

void DashboardWidget::drawTopThreats(QPainter &p) {
  p.save();

  QRect chartRect(width() / 2 + 10, 190, width() / 2 - 30, 250);

  // Background
  p.fillRect(chartRect, QColor(52, 73, 94, 100));
  p.setPen(QPen(QColor("#7f8c8d"), 1));
  p.drawRect(chartRect);

  // Title
  QFont titleFont("Noto Sans", 13, QFont::Bold);
  p.setFont(titleFont);
  p.setPen(Qt::white);
  p.drawText(chartRect.adjusted(10, 5, -10, -230), "Top Threats Detected");

  if (topThreats.isEmpty()) {
    p.drawText(chartRect, Qt::AlignCenter, "No threats detected");
    p.restore();
    return;
  }

  // Draw bar chart
  QRect graphRect = chartRect.adjusted(20, 40, -20, -20);

  int maxCount = 0;
  for (auto it = topThreats.begin(); it != topThreats.end(); ++it) {
    if (it.value() > maxCount)
      maxCount = it.value();
  }
  if (maxCount == 0)
    maxCount = 1;

  int barHeight = graphRect.height() / qMax(topThreats.size(), 1) - 10;
  int y = graphRect.top();

  QFont labelFont2("Noto Sans", 10);
  p.setFont(labelFont2);

  for (auto it = topThreats.begin(); it != topThreats.end(); ++it) {
    QString name = it.key();
    int count = it.value();

    // Truncate long names
    if (name.length() > 25) {
      name = name.left(22) + "...";
    }

    // Bar
    int barWidth = (count * (graphRect.width() - 150) / maxCount);
    QRect barRect(graphRect.left() + 150, y, barWidth, barHeight);

    // Gradient
    QLinearGradient gradient(barRect.topLeft(), barRect.topRight());
    gradient.setColorAt(0, QColor("#e74c3c"));
    gradient.setColorAt(1, QColor("#c0392b"));
    p.fillRect(barRect, gradient);

    // Label
    p.setPen(Qt::white);
    p.drawText(QRect(graphRect.left(), y, 145, barHeight),
               Qt::AlignVCenter | Qt::AlignLeft, name);

    // Count
    p.drawText(QRect(barRect.right() + 5, y, 40, barHeight),
               Qt::AlignVCenter | Qt::AlignLeft, QString::number(count));

    y += barHeight + 10;
  }

  p.restore();
}

void DashboardWidget::setChartsVisible(bool visible) {
  chartsVisible = visible;
  update();
}
