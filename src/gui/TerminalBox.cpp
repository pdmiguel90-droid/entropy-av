// SPDX-License-Identifier: GPL-3.0-or-later

#include "TerminalBox.hpp"
#include <QPainter>
#include <QVBoxLayout>
#include <QFontMetrics>
#include <QStyleOption>

TerminalBox::TerminalBox(const QString &title, Style style, QWidget *parent)
  : QFrame(parent), m_title(title), m_style(style), m_accent(0, 212, 255)
{
  setMinimumHeight(60);
  auto *lay = new QVBoxLayout(this);
  lay->setContentsMargins(16, 22, 16, 14);
  lay->setSpacing(8);
  setLayout(lay);
}

void TerminalBox::paintEvent(QPaintEvent *) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing, false);

  QColor fg = m_accent.isValid() ? m_accent : palette().text().color();
  QColor dim = fg;
  dim.setAlpha(60);

  p.setPen(QPen(fg, 1));
  p.setFont(QFont("JetBrains Mono, Fira Code, Consolas, monospace", 10));

  int w = width();
  int h = height();
  int left = 0, right = w, top = 0, bot = h;

  // Box-drawing characters
  auto u = [](char16_t c) { return QChar(c); };
  struct BoxChars { QChar tl, tr, bl, br, h, v; };
  BoxChars ch;
  switch (m_style) {
    case Double:
      ch = {u(0x2554), u(0x2557), u(0x255A), u(0x255D), u(0x2550), u(0x2551)}; break;
    case Rounded:
      ch = {u(0x256D), u(0x256E), u(0x2570), u(0x256F), u(0x2500), u(0x2502)}; break;
    default:
      ch = {u(0x250C), u(0x2510), u(0x2514), u(0x2518), u(0x2500), u(0x2502)}; break;
  }

  QFontMetrics fm(p.font());
  int charW = fm.horizontalAdvance(ch.h);
  int lineY = 4;

  // ── Top border ──
  if (m_title.isEmpty()) {
    QString topLine = QString(ch.tl) + QString(ch.h).repeated((w - charW * 2) / charW) + QString(ch.tr);
    p.drawText(0, lineY, w, fm.height(), Qt::AlignLeft | Qt::AlignTop, topLine);
    // Bottom
    QString botLine = QString(ch.bl) + QString(ch.h).repeated((w - charW * 2) / charW) + QString(ch.br);
    p.drawText(0, bot - fm.height(), w, fm.height(), Qt::AlignLeft | Qt::AlignTop, botLine);
  } else {
    // Title with padding
    int titleW = fm.horizontalAdvance(m_title) + charW * 4;
    int side = (w - titleW) / 2;
    int sideChars = qMax(1, side / charW);
    int used = sideChars * 2 * charW + titleW;
    int offset = (w - used) / 2;

    // Left part of top border + title + right part
    QString leftPart  = QString(ch.tl) + QString(ch.h).repeated(sideChars);
    QString rightPart = QString(ch.h).repeated(sideChars) + QString(ch.tr);

    int y = lineY;
    p.drawText(offset, y, sideChars * charW, fm.height(), Qt::AlignLeft | Qt::AlignTop, leftPart);
    p.setPen(fg);
    int titleX = offset + leftPart.length();
    p.drawText(titleX, y, titleW, fm.height(), Qt::AlignCenter, " " + m_title + " ");
    p.setPen(QPen(fg, 1));
    int rightX = titleX + titleW;
    p.drawText(rightX, y, sideChars * charW, fm.height(), Qt::AlignLeft | Qt::AlignTop, rightPart);

    // Bottom border
    QString botLine = QString(ch.bl) + QString(ch.h).repeated((w - charW * 2) / charW) + QString(ch.br);
    p.drawText(0, bot - fm.height(), w, fm.height(), Qt::AlignLeft | Qt::AlignTop, botLine);
  }

  // ── Vertical borders ──
  int topBorderEnd = lineY + fm.height();
  int botBorderStart = bot - fm.height();

  // Left
  for (int y = topBorderEnd; y < botBorderStart; y += fm.height()) {
    p.drawText(0, y, charW, fm.height(), Qt::AlignCenter, QString(ch.v));
  }
  // Right
  for (int y = topBorderEnd; y < botBorderStart; y += fm.height()) {
    p.drawText(w - charW, y, charW, fm.height(), Qt::AlignCenter, QString(ch.v));
  }
}
