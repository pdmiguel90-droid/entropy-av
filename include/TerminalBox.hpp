// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef TERMINALBOX_HPP
#define TERMINALBOX_HPP

#include <QFrame>
#include <QString>
#include <QColor>

class QPaintEvent;

class TerminalBox : public QFrame {
  Q_OBJECT
public:
  enum Style { Single, Double, Rounded };

  explicit TerminalBox(const QString &title = QString(),
                       Style style = Double,
                       QWidget *parent = nullptr);

protected:
  void paintEvent(QPaintEvent *event) override;

private:
  QString m_title;
  Style m_style;
  QColor m_accent;
};

#endif
