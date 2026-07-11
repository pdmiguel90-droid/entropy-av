// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef BANNERWIDGET_HPP
#define BANNERWIDGET_HPP

#include <QWidget>
#include <QSvgRenderer>

class BannerWidget : public QWidget {
  Q_OBJECT
public:
  explicit BannerWidget(QWidget *parent = nullptr);
protected:
  void paintEvent(QPaintEvent *event) override;
private:
  QSvgRenderer m_renderer;
};

#endif
