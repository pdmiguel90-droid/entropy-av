// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef TERMINALPROGRESS_HPP
#define TERMINALPROGRESS_HPP

#include <QWidget>

class TerminalProgress : public QWidget {
  Q_OBJECT
  Q_PROPERTY(int value READ value WRITE setValue)
public:
  explicit TerminalProgress(QWidget *parent = nullptr);

  int value() const { return m_value; }
  void setValue(int percent);

protected:
  void paintEvent(QPaintEvent *event) override;

private:
  int m_value = 0;
  QColor m_barColor{0, 212, 255};
  QString m_label;
};

#endif
