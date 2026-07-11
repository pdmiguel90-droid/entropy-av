// SPDX-License-Identifier: GPL-3.0-or-later

#include "TerminalProgress.hpp"
#include <QPainter>
#include <QFontMetrics>

TerminalProgress::TerminalProgress(QWidget *parent)
  : QWidget(parent)
{
  setMinimumHeight(22);
  setFixedHeight(22);
}

void TerminalProgress::setValue(int percent) {
  m_value = qBound(0, percent, 100);
  update();
}

void TerminalProgress::paintEvent(QPaintEvent *) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing, false);

  QFont font("JetBrains Mono, Fira Code, Consolas, monospace", 10);
  p.setFont(font);
  QFontMetrics fm(font);

  int barW = width();
  int barH = height();
  int charW = fm.horizontalAdvance(QChar(0x2588)); // █

  // Fill chars = filled, empty chars = ░
  int totalChars = qMax(4, barW / charW - 2);
  int filled = totalChars * m_value / 100;

  QString bar = "[";
  bar += QString(static_cast<QChar>(0x2588)).repeated(filled);
  bar += QString(static_cast<QChar>(0x2591)).repeated(totalChars - filled);
  bar += "]";

  // Label on the right if set
  QString text = bar;
  if (!m_label.isEmpty()) {
    text += "  " + m_label;
  }

  QColor fg = m_barColor;
  p.setPen(fg);
  p.drawText(0, 0, barW, barH, Qt::AlignLeft | Qt::AlignVCenter, text);

  // Paint the filled portion of the bar in accent color
  // The ░ chars remain dim
  QColor dim = fg;
  dim.setAlpha(40);
  p.setPen(dim);

  // Actually, let me paint each section properly
  // First, paint the whole thing dim
  // Then overlay the filled portion in accent
  // Re-draw: dim background, then overlay bright
  // Simpler approach: just draw two text segments

  QString filledPart = QString(static_cast<QChar>(0x2588)).repeated(filled);
  QString emptyPart  = QString(static_cast<QChar>(0x2591)).repeated(totalChars - filled);

  p.setPen(dim);
  p.drawText(0, 0, barW, barH, Qt::AlignLeft | Qt::AlignVCenter,
             "[" + filledPart + emptyPart + "]");

  // Overlay filled part in accent
  p.setPen(fg);
  int startX = fm.horizontalAdvance("[");
  p.drawText(startX, 0, fm.horizontalAdvance(filledPart), barH,
             Qt::AlignLeft | Qt::AlignVCenter, filledPart);

  // Draw label
  if (!m_label.isEmpty()) {
    int labelX = startX + fm.horizontalAdvance(emptyPart) + fm.horizontalAdvance("]  ");
    p.setPen(fg);
    p.drawText(labelX, 0, barW - labelX, barH,
               Qt::AlignLeft | Qt::AlignVCenter, m_label);
  }
}
