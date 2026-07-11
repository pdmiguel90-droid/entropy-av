// SPDX-License-Identifier: GPL-3.0-or-later

#include "BannerWidget.hpp"
#include <QPainter>
#include <QPaintEvent>

BannerWidget::BannerWidget(QWidget *parent)
    : QWidget(parent), m_renderer(QString(":/icons/banner.svg")) {
  setMinimumHeight(100);
  setMaximumHeight(160);
  setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
}

void BannerWidget::paintEvent(QPaintEvent *) {
  if (!m_renderer.isValid()) return;
  QPainter p(this);
  QSize sz = m_renderer.defaultSize();
  double aspect = (double)sz.width() / sz.height();
    int w = width();
    int h = qMin(height(), (int)(w / aspect));
    int bw = qMin((int)(h * aspect), w);
    QRect r(0, 0, bw, h);
  m_renderer.render(&p, r);
}
