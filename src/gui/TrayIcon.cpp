// SPDX-License-Identifier: GPL-3.0-or-later

#include "TrayIcon.hpp"
#include <QAction>
#include <QApplication>
#include <QCoreApplication>
#include <QMenu>
#include <QPainter>
#include <QPixmap>
#include <QSvgRenderer>

TrayIcon::TrayIcon(QMainWindow *mw, QObject *parent)
    : QObject(parent), mainWindow(mw) {
  trayIcon = new QSystemTrayIcon(this);

  createIcons();
  setStatus(Safe);

  createActions();

  // Connect click to show window
  connect(trayIcon, &QSystemTrayIcon::activated,
          [this](QSystemTrayIcon::ActivationReason reason) {
            if (reason == QSystemTrayIcon::Trigger) {
              mainWindow->show();
              mainWindow->raise();
              mainWindow->activateWindow();
            }
          });

  trayIcon->show();
}

void TrayIcon::createIcons() {
  auto paintIcon = [](const QColor &tint) -> QIcon {
    QSvgRenderer renderer(QString(":/icons/app.svg"));
    QPixmap pixmap(64, 64);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    renderer.render(&painter);
    if (tint.alpha() > 0) {
      painter.setCompositionMode(QPainter::CompositionMode_SourceAtop);
      painter.fillRect(pixmap.rect(), tint);
    }
    painter.end();
    return QIcon(pixmap);
  };

  iconSafe = paintIcon(QColor(0, 0, 0, 0));
  iconWarning = paintIcon(QColor(241, 196, 15, 80));
  iconDanger = paintIcon(QColor(231, 76, 60, 80));
}

void TrayIcon::setStatus(Status status) {
  switch (status) {
  case Safe:
    trayIcon->setIcon(iconSafe);
    break;
  case Warning:
    trayIcon->setIcon(iconWarning);
    break;
  case Danger:
    trayIcon->setIcon(iconDanger);
    break;
  }
}

void TrayIcon::createActions() {
  trayMenu = new QMenu();

  auto svgIcon = [](const QString &path, int size = 18) -> QIcon {
    QSvgRenderer r(path);
    QPixmap pm(size, size);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    r.render(&p);
    p.end();
    return QIcon(pm);
  };

  // App Header (non-clickable)
  QAction *headerAction = new QAction(tr("Entropy-AV"), this);
  headerAction->setIcon(svgIcon(":/icons/app.svg"));
  QFont headerFont = headerAction->font();
  headerFont.setBold(true);
  headerFont.setPointSize(headerFont.pointSize() + 1);
  headerAction->setFont(headerFont);
  headerAction->setEnabled(false);
  trayMenu->addAction(headerAction);

  // Database info
  QAction *dbInfoAction = new QAction(tr("Virus Definitions: Ready"), this);
  dbInfoAction->setEnabled(false);
  trayMenu->addAction(dbInfoAction);

  trayMenu->addSeparator();

  // Update submenu
  QMenu *updateMenu = new QMenu(tr("Update Database"), trayMenu);

  QAction *updateOnlineAction = new QAction(tr("Update Online"), this);
  updateOnlineAction->setIcon(svgIcon(":/icons/globe.svg"));
  connect(updateOnlineAction, &QAction::triggered, this, &TrayIcon::updateOnlineRequested);
  updateMenu->addAction(updateOnlineAction);

  QAction *updateLocalAction = new QAction(tr("Load Local File"), this);
  updateLocalAction->setIcon(svgIcon(":/icons/scan.svg"));
  connect(updateLocalAction, &QAction::triggered, this, &TrayIcon::updateLocalRequested);
  updateMenu->addAction(updateLocalAction);

  trayMenu->addMenu(updateMenu);

  // Scan device
  QAction *scanAction = new QAction(tr("Scan Device..."), this);
  scanAction->setIcon(svgIcon(":/icons/scan.svg"));
  connect(scanAction, &QAction::triggered, [this]() {
    qDebug() << "Scan device requested from tray";
  });
  trayMenu->addAction(scanAction);

  trayMenu->addSeparator();

  // Show window
  QAction *showAction = new QAction(tr("Show Dashboard"), this);
  showAction->setIcon(svgIcon(":/icons/home.svg"));
  connect(showAction, &QAction::triggered, this, &TrayIcon::showWindow);
  trayMenu->addAction(showAction);

  trayMenu->addSeparator();

  // Quit
  QAction *quitAction = new QAction(tr("Quit"), this);
  quitAction->setIcon(svgIcon(":/icons/shield_warn.svg"));
  connect(quitAction, &QAction::triggered, qApp, &QCoreApplication::quit);
  trayMenu->addAction(quitAction);

  trayIcon->setContextMenu(trayMenu);
}

void TrayIcon::showWindow() {
  mainWindow->show();
  mainWindow->raise();
  mainWindow->activateWindow();
}

void TrayIcon::showMessage(const QString &title, const QString &msg,
                           QSystemTrayIcon::MessageIcon icon) {
  if (trayIcon->isVisible()) {
    trayIcon->showMessage(title, msg, icon);
  }
}

void TrayIcon::setToolTip(const QString &tip) {
  trayIcon->setToolTip(tip);
}
