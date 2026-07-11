// SPDX-License-Identifier: GPL-3.0-or-later

#include "DashboardPage.hpp"
#include "CloudScanner.hpp"
#include "CloudSignatureManager.hpp"
#include "ScanHistoryManager.hpp"
#include "SettingsManager.hpp"
#include "SignatureDatabase.hpp"
#include "ThemeManager.hpp"
#include "UpdateManager.hpp"
#include "ui_DashboardPage.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QScrollArea>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QMenu>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QSvgRenderer>
#include <QVBoxLayout>

static int calcProtectionScore() {
  auto &s = SettingsManager::instance();
  int score = 0;
  if (s.getRealTimeProtectionEnabled())  score += 35;
  if (s.getProcessMonitoringEnabled())   score += 25;
  if (s.getHeuristicEnabled())           score += 20;
  if (s.getCloudEnabled())               score += 10;
  if (UpdateManager::instance().getDatabaseStatus() == UpdateManager::Updated) score += 10;
  return qMin(score, 100);
}

static QPixmap loadSvg(const QString &path, int size) {
  QSvgRenderer r(path);
  QPixmap pm(size, size);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  r.render(&p);
  p.end();
  return pm;
}

static QPixmap renderChart(const QVector<int> &values, int width, int height,
                           const QString &barColor, const QString &bgColor) {
  QPixmap pm(width, height);
  pm.fill(QColor(bgColor));
  QPainter p(&pm);
  p.setRenderHint(QPainter::Antialiasing);

  if (values.isEmpty()) return pm;

  int maxVal = *std::max_element(values.begin(), values.end());
  if (maxVal == 0) maxVal = 1;

  int barCount = values.size();
  int barW = (width - 20) / barCount;
  int gap = 4;
  int baseY = height - 10;

  for (int i = 0; i < barCount; ++i) {
    int barH = (values[i] * (height - 20)) / maxVal;
    int x = 10 + i * barW + gap / 2;
    int y = baseY - barH;

    QColor c(barColor);
    c.setAlpha(180);
    p.setBrush(c);
    p.setPen(Qt::NoPen);
    p.drawRoundedRect(x, y, barW - gap, barH, 3, 3);
  }

  p.end();
  return pm;
}

DashboardPage::DashboardPage(QWidget *parent)
    : QWidget(parent), ui(new Ui::DashboardPage),
      m_refreshTimer(new QTimer(this)), m_statusTimer(new QTimer(this)),
      m_dataLoaded(false) {
  ui->setupUi(this);

  auto &tm = ThemeManager::instance();
  const QString accent = tm.color("accent");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString textMuted = tm.color("text_muted");
  const QString success = tm.color("success");
  const QString danger = tm.color("danger");
  const QString warningClr = tm.color("warning");
  const QString cardBg = tm.color("bg_secondary");
  const QString border = tm.color("border");

  ui->headerWidget->hide();
  ui->statusCard->hide();
  ui->shieldsCard->hide();
  while (ui->cardsRow->count()) {
    auto *it = ui->cardsRow->takeAt(0);
    if (it && it->widget()) it->widget()->hide();
    delete it;
  }

  // Wrap contentWidget in a scroll area
  auto *contentWidget = ui->contentWidget;
  auto *mainLayout = ui->mainLayout;
  mainLayout->removeWidget(contentWidget);
  auto *scrollArea = new QScrollArea();
  scrollArea->setFrameShape(QFrame::NoFrame);
  scrollArea->setWidgetResizable(true);
  scrollArea->setWidget(contentWidget);
  scrollArea->setStyleSheet(QString("QScrollArea { background: transparent; }"));
  scrollArea->viewport()->setStyleSheet(QString("background: transparent;"));
  mainLayout->addWidget(scrollArea);

  QLayoutItem *spacer = nullptr;
  for (int i = 0; i < ui->contentLayout->count(); ++i) {
    auto *item = ui->contentLayout->itemAt(i);
    if (item && item->spacerItem()) {
      spacer = ui->contentLayout->takeAt(i);
      break;
    }
  }

  auto cl = ui->contentLayout;
  cl->setSpacing(8);

  auto sectionHeader = [&](const QString &title, const QString &objName) -> QLabel * {
    QLabel *lbl = new QLabel(title);
    lbl->setObjectName(objName);
    lbl->setStyleSheet(
        QString("font-size: 12px; font-weight: 700; letter-spacing: 2px; "
                "color: %1; background: transparent; "
                "border-left: 3px solid %2; "
                "padding: 10px 0 6px 18px; margin: 0;")
            .arg(textMuted, accent));
    return lbl;
  };

  auto cardWidget = [&](QWidget *inner) -> QWidget * {
    QWidget *w = new QWidget();
    w->setStyleSheet(
        QString("background: %1; border-radius: 10px;")
            .arg(adjustColor(cardBg, 0.15)));
    QVBoxLayout *wl = new QVBoxLayout(w);
    wl->setContentsMargins(16, 12, 16, 12);
    wl->addWidget(inner);
    return w;
  };

  // ── Header ──
  QWidget *dashHeader = new QWidget();
  QHBoxLayout *headerLay = new QHBoxLayout(dashHeader);
  headerLay->setContentsMargins(0, 0, 0, 0);
  QLabel *dashTitle = new QLabel(tr("Dashboard"));
  dashTitle->setObjectName("dashTitle");
  dashTitle->setStyleSheet(
      QString("font-size: 22px; font-weight: 800; color: %1;").arg(text));
  headerLay->addWidget(dashTitle);
  headerLay->addStretch();
  QPushButton *gearBtn = new QPushButton();
  gearBtn->setObjectName("gearBtn");
  gearBtn->setIcon(QIcon(loadSvg(":/icons/gear.svg", 20)));
  gearBtn->setFixedSize(32, 32);
  gearBtn->setCursor(Qt::PointingHandCursor);
  gearBtn->setToolTip(tr("Customize Dashboard"));
  gearBtn->setStyleSheet(
      QString("QPushButton { background: transparent; border: none; }"
              "QPushButton:hover { background: %1; border-radius: 6px; }")
          .arg(adjustColor(border, 0.3)));
  headerLay->addWidget(gearBtn);
  cl->addWidget(dashHeader);

  // ── STATUS section ──
  m_sectionHeaders["secStatus"] = sectionHeader(tr("STATUS"), "secStatus");
  cl->addWidget(m_sectionHeaders["secStatus"]);
  QWidget *statusCardW = new QWidget();
  statusCardW->setObjectName("dashCardStatus");
  statusCardW->setStyleSheet(
      QString("background: %1; border-radius: 10px;")
          .arg(adjustColor(cardBg, 0.15)));
  QVBoxLayout *statusOuterL = new QVBoxLayout(statusCardW);
  statusOuterL->setContentsMargins(20, 16, 20, 16);

  QWidget *statusRow = new QWidget();
  QHBoxLayout *srL = new QHBoxLayout(statusRow);
  srL->setContentsMargins(0, 0, 0, 0);

  QLabel *shieldIcon = new QLabel();
  shieldIcon->setPixmap(loadSvg(":/icons/shield_check.svg", 48));
  shieldIcon->setStyleSheet("background: transparent;");
  srL->addWidget(shieldIcon);
  srL->addSpacing(16);

  QWidget *stWrap = new QWidget();
  QVBoxLayout *stL = new QVBoxLayout(stWrap);
  stL->setContentsMargins(0, 0, 0, 0);
  stL->setSpacing(4);
  QLabel *stTitle = new QLabel(tr("You Are Protected"));
  stTitle->setObjectName("dashStatusTitle");
  stTitle->setStyleSheet(
      QString("font-size: 20px; font-weight: 700; color: %1; "
              "background: transparent;").arg(success));
  QLabel *stDesc = new QLabel(tr("All security layers active. No threats detected."));
  stDesc->setObjectName("dashStatusDesc");
  stDesc->setStyleSheet(
      QString("font-size: 13px; color: %1; background: transparent;").arg(textSec));
  stL->addWidget(stTitle);
  stL->addWidget(stDesc);
  srL->addWidget(stWrap, 1);

  QWidget *scWrap = new QWidget();
  QVBoxLayout *scL = new QVBoxLayout(scWrap);
  scL->setContentsMargins(0, 0, 0, 0);
  scL->setSpacing(0);
  QLabel *scVal = new QLabel("92%");
  scVal->setObjectName("dashScoreVal");
  scVal->setAlignment(Qt::AlignRight);
  scVal->setStyleSheet(
      QString("font-size: 30px; font-weight: 900; color: %1; "
              "background: transparent;").arg(success));
  QLabel *scTtl = new QLabel(tr("PROTECTION"));
  scTtl->setObjectName("dashScoreTtl");
  scTtl->setAlignment(Qt::AlignRight);
  scTtl->setStyleSheet(
      QString("font-size: 11px; font-weight: 700; color: %1; "
              "letter-spacing: 2px; background: transparent;").arg(textMuted));
  scL->addWidget(scVal);
  scL->addWidget(scTtl);
  srL->addWidget(scWrap);

  statusOuterL->addWidget(statusRow);
  cl->addWidget(statusCardW);

  // ── Update Banner (hidden unless DB is outdated) ──
  m_updateBanner = new QLabel();
  m_updateBanner->setObjectName("dashUpdateBanner");
  m_updateBanner->setWordWrap(true);
  m_updateBanner->setOpenExternalLinks(true);
  m_updateBanner->setVisible(false);
  cl->addWidget(m_updateBanner);

  // ── STATISTICS section ──
  m_sectionHeaders["secStats"] = sectionHeader(tr("STATISTICS"), "secStats");
  cl->addWidget(m_sectionHeaders["secStats"]);
  QWidget *statsCardW = new QWidget();
  statsCardW->setObjectName("dashCardStats");
  statsCardW->setStyleSheet(
      QString("background: %1; border-radius: 10px;")
          .arg(adjustColor(cardBg, 0.15)));
  QVBoxLayout *statsOuterL = new QVBoxLayout(statsCardW);
  statsOuterL->setContentsMargins(16, 12, 16, 12);

  QWidget *statsRow = new QWidget();
  QHBoxLayout *stR = new QHBoxLayout(statsRow);
  stR->setContentsMargins(0, 0, 0, 0);
  stR->setSpacing(20);

  auto statTile = [&](const QString &key, const QString &label, const QString &val,
                       const QString &clr) -> QWidget * {
    QWidget *w = new QWidget();
    w->setStyleSheet(
        QString("background: transparent; border-left: 3px solid %1; "
                "padding-left: 12px;").arg(clr));
    QVBoxLayout *l = new QVBoxLayout(w);
    l->setContentsMargins(0, 2, 4, 4);
    l->setSpacing(2);
    QLabel *v = new QLabel(val);
    v->setObjectName("statVal_" + key);
    v->setStyleSheet(
        QString("font-size: 22px; font-weight: 800; color: %1; "
                "background: transparent;").arg(clr));
    QLabel *lb = new QLabel(label);
    lb->setStyleSheet(
        QString("font-size: 10px; font-weight: 700; color: %1; "
                "letter-spacing: 2px; background: transparent;").arg(textMuted));
    l->addWidget(v);
    l->addWidget(lb);
    m_cards.append({key, label, v, lb});
    return w;
  };

  stR->addWidget(statTile("SCANS",      tr("SCANS"),       "0", accent));
  stR->addWidget(statTile("THREATS",    tr("THREATS"),     "0", danger));
  stR->addWidget(statTile("QUARANTINE", tr("QUARANTINE"),  "0", warningClr));
  stR->addWidget(statTile("SIGNATURES", tr("SIGNATURES"),  "0", success));
  stR->addWidget(statTile("VT",         tr("VIRUSTOTAL"),  "\u2717 0", textMuted));
  stR->addWidget(statTile("MB",         tr("MALWAREBAZAAR"),"\u2717 0", textMuted));
  stR->addStretch();
  statsOuterL->addWidget(statsRow);
  cl->addWidget(statsCardW);

  // ── SHIELDS section ──
  m_sectionHeaders["secShields"] = sectionHeader(tr("SHIELDS"), "secShields");
  cl->addWidget(m_sectionHeaders["secShields"]);
  QWidget *shieldsCardW = new QWidget();
  shieldsCardW->setObjectName("dashCardShields");
  shieldsCardW->setStyleSheet(
      QString("background: %1; border-radius: 10px;")
          .arg(adjustColor(cardBg, 0.15)));
  QVBoxLayout *shieldsOuterL = new QVBoxLayout(shieldsCardW);
  shieldsOuterL->setContentsMargins(16, 12, 16, 12);

  QWidget *shRow = new QWidget();
  QHBoxLayout *shL = new QHBoxLayout(shRow);
  m_shieldLayout = shL;
  shL->setContentsMargins(0, 0, 0, 0);
  shL->setSpacing(12);

  struct ShieldDef { QString iconPath, name, key; };
  QVector<ShieldDef> shields = {
    {":/icons/shield.svg",    tr("Real-Time"),  "realTime"},
    {":/icons/process.svg",   tr("Process"),    "process"},
    {":/icons/heuristic.svg", tr("Heuristic"),  "heuristic"},
    {":/icons/cloud.svg",     tr("Cloud"),      "cloud"},
  };

  auto makeShield = [&](const ShieldDef &d) {
    auto &s = SettingsManager::instance();
    auto isOn = [&]() -> bool {
      if (d.key == "realTime")  return s.getRealTimeProtectionEnabled();
      if (d.key == "process")   return s.getProcessMonitoringEnabled();
      if (d.key == "heuristic") return s.getHeuristicEnabled();
      if (d.key == "cloud")     return s.getCloudEnabled();
      return false;
    };
    bool on = isOn();
    auto *btn = new QPushButton();
    btn->setProperty("shieldKey", d.key);
    btn->setProperty("shieldName", d.name);
    btn->setCheckable(true);
    btn->setChecked(on);
    btn->setCursor(Qt::PointingHandCursor);
    btn->setIcon(QIcon(loadSvg(d.iconPath, 24)));
    btn->setText(QString("  %1  %2").arg(d.name, on ? tr("ON") : tr("OFF")));
    btn->setStyleSheet(
        QString("QPushButton { background: transparent; border: 2px solid %1; "
                "border-radius: 18px; padding: 12px 24px; font-size: 14px; "
                "font-weight: 700; color: %2; }"
                "QPushButton:hover { background: %3; border-color: %4; }"
                "QPushButton:checked { background: %4; border-color: %4; "
                "color: %5; }")
            .arg(textMuted, textSec, adjustColor(border, 0.2), success, text));
    connect(btn, &QPushButton::clicked, this, [this, btn, d]() {
      auto &s = SettingsManager::instance();
      bool was = false;
      if (d.key == "realTime")  was = s.getRealTimeProtectionEnabled();
      if (d.key == "process")   was = s.getProcessMonitoringEnabled();
      if (d.key == "heuristic") was = s.getHeuristicEnabled();
      if (d.key == "cloud")     was = s.getCloudEnabled();
      if (d.key == "realTime")  s.setRealTimeProtectionEnabled(!was);
      if (d.key == "process")   s.setProcessMonitoringEnabled(!was);
      if (d.key == "heuristic") s.setHeuristicEnabled(!was);
      if (d.key == "cloud")     s.setCloudEnabled(!was);
      updateStats();
      emit s.settingsChanged();
    });
    return btn;
  };

  for (auto &s : shields)
    shL->addWidget(makeShield(s));
  shL->addStretch();
  shieldsOuterL->addWidget(shRow);
  cl->addWidget(shieldsCardW);

  // ── BROWSER ADDONS section ──
  m_sectionHeaders["secAddons"] = sectionHeader(tr("BROWSER ADDONS"), "secAddons");
  cl->addWidget(m_sectionHeaders["secAddons"]);
  QWidget *addonsCardW = new QWidget();
  addonsCardW->setObjectName("dashCardAddons");
  addonsCardW->setStyleSheet(
      QString("background: %1; border-radius: 10px;")
          .arg(adjustColor(cardBg, 0.15)));
  QVBoxLayout *addonsOuterL = new QVBoxLayout(addonsCardW);
  addonsOuterL->setContentsMargins(16, 12, 16, 12);

  QWidget *addonsRow = new QWidget();
  QHBoxLayout *adL = new QHBoxLayout(addonsRow);
  adL->setContentsMargins(0, 0, 0, 0);
  adL->setSpacing(16);

  struct AddonDef { QString key, iconPath, name; };
  QVector<AddonDef> addons = {
    {"chrome",     ":/icons/chrome.svg",     tr("Chrome / Chromium")},
    {"firefox",    ":/icons/firefox.svg",    tr("Firefox")},
    {"thunderbird",":/icons/thunderbird.svg", tr("Thunderbird")},
  };

  auto addonPanel = [&](const AddonDef &d) -> QWidget * {
    QWidget *panel = new QWidget();
    panel->setStyleSheet(
        QString("background: transparent; border: none; "
                "border-radius: 8px; padding: 0;"));
    QHBoxLayout *pl = new QHBoxLayout(panel);
    pl->setContentsMargins(12, 10, 12, 10);
    pl->setSpacing(10);

    QLabel *ico = new QLabel();
    ico->setPixmap(loadSvg(d.iconPath, 32));
    ico->setStyleSheet("background: transparent;");
    pl->addWidget(ico);

    QWidget *infoW = new QWidget();
    QVBoxLayout *infoL = new QVBoxLayout(infoW);
    infoL->setContentsMargins(0, 0, 0, 0);
    infoL->setSpacing(1);

    QLabel *nmL = new QLabel(d.name);
    nmL->setStyleSheet(
        QString("font-size: 13px; font-weight: 700; color: %1; "
                "background: transparent;").arg(text));
    nmL->setObjectName("addonName_" + d.key);
    infoL->addWidget(nmL);

    QLabel *detL = new QLabel(tr("Detected: 0"));
    detL->setObjectName("addonDet_" + d.key);
    detL->setStyleSheet(
        QString("font-size: 11px; font-weight: 600; color: %1; "
                "background: transparent;").arg(danger));
    infoL->addWidget(detL);

    QLabel *blkL = new QLabel(tr("Blocked: 0"));
    blkL->setObjectName("addonBlk_" + d.key);
    blkL->setStyleSheet(
        QString("font-size: 11px; font-weight: 600; color: %1; "
                "background: transparent;").arg(success));
    infoL->addWidget(blkL);

    pl->addWidget(infoW, 1);

    return panel;
  };

  for (auto &a : addons)
    adL->addWidget(addonPanel(a));
  adL->addStretch();
  addonsOuterL->addWidget(addonsRow);
  cl->addWidget(addonsCardW);

  if (spacer) cl->addItem(spacer);

  // ── Card visibility menu ──
  struct Opt { QString key; QString label; QWidget *card; QString headerKey; };
  QVector<Opt> opts = {
    {"dash_status",  tr("Status"),     statusCardW, "secStatus"},
    {"dash_stats",   tr("Statistics"), statsCardW,  "secStats"},
    {"dash_shields", tr("Shields"),   shieldsCardW, "secShields"},
    {"dash_addons",  tr("Addons"),    addonsCardW,  "secAddons"},
  };

  QMenu *menu = new QMenu(gearBtn);
  menu->setStyleSheet(
      QString("QMenu { background: %1; padding: 6px; }"
              "QMenu::item { padding: 8px 28px; color: %3; font-size: 13px; }"
              "QMenu::item:selected { background: %4; }"
              "QMenu::item:checked { font-weight: bold; }")
          .arg(cardBg, textSec, accent));

  for (auto &o : opts) {
    bool v = SettingsManager::instance().getValue(o.key, true).toBool();
    if (o.card) o.card->setVisible(v);
    if (m_sectionHeaders.contains(o.headerKey))
      m_sectionHeaders[o.headerKey]->setVisible(v);
    QAction *a = menu->addAction(o.label);
    a->setCheckable(true);
    a->setChecked(v);
    connect(a, &QAction::toggled, this, [this, o](bool c) {
      SettingsManager::instance().setValue(o.key, c);
      if (o.card) o.card->setVisible(c);
      if (m_sectionHeaders.contains(o.headerKey))
        m_sectionHeaders[o.headerKey]->setVisible(c);
    });
  }
  gearBtn->setMenu(menu);

  // ── Timers + Connections ──
  m_refreshTimer->setInterval(60000);
  connect(m_refreshTimer, &QTimer::timeout, this, [this]() {
    if (m_dataLoaded) updateCardValues();
  });
  m_refreshTimer->start();

  m_statusTimer->setInterval(5000);
  connect(m_statusTimer, &QTimer::timeout, this, [this]() {
    refreshStatusAndShields();
    refreshAddonStats();
  });
  m_statusTimer->start();

  connect(&ScanHistoryManager::instance(), &ScanHistoryManager::historyChanged,
          this, [this]() { if (m_dataLoaded) updateCardValues(); });
  connect(&SettingsManager::instance(), &SettingsManager::settingsChanged,
          this, [this]() {
            if (!m_dataLoaded) return;
            updateCardValues();
            refreshStatusAndShields();
            refreshAddonStats();
          });

  m_dataLoaded = true;
}

DashboardPage::~DashboardPage() { delete ui; }

QString DashboardPage::adjustColor(const QString &hex, double factor) {
  QColor c(hex);
  if (!c.isValid()) return hex;
  int r = qBound(0, c.red()   + static_cast<int>(c.red()   * factor), 255);
  int g = qBound(0, c.green() + static_cast<int>(c.green() * factor), 255);
  int b = qBound(0, c.blue()  + static_cast<int>(c.blue()  * factor), 255);
  return QColor(r, g, b).name();
}

void DashboardPage::updateProtectionScore() {
    auto &tm = ThemeManager::instance();
    auto *scVal = findChild<QLabel *>("dashScoreVal");
    if (!scVal) return;
    int score = calcProtectionScore();
    QString clr = score >= 80 ? tm.color("success") : score >= 50 ? tm.color("warning") : tm.color("danger");
    scVal->setText(QString("%1%").arg(score));
    scVal->setStyleSheet(
        QString("font-size: 30px; font-weight: 900; color: %1; background: transparent;").arg(clr));
}

void DashboardPage::updateCardValues() {
  auto &history = ScanHistoryManager::instance();
  auto scans = history.getRecentScans(100);
  auto upd = [&](const QString &name, const QString &val) {
    auto *lbl = findChild<QLabel *>("statVal_" + name);
    if (lbl) lbl->setText(val);
  };
  upd("SCANS", QString::number(scans.size()));
  upd("THREATS", QString::number(history.getTotalThreatsCount(3650)));
  upd("QUARANTINE", QString::number(
      static_cast<int>(ScanHistoryManager::instance().getQuarantineFiles().size())));
  auto sigCounts = SignatureDatabase::instance().getCounts();
  int total = sigCounts.total + CloudSignatureManager::instance().count();
  upd("SIGNATURES", QString::number(total));
  auto *sigVal = findChild<QLabel *>("statVal_SIGNATURES");
  if (sigVal) {
    auto sig = SignatureDatabase::instance().getCounts();
    sigVal->setToolTip(
        tr("Windows: %1  |  Linux: %2  |  macOS: %3  |  Other: %4")
            .arg(sig.windows).arg(sig.linuxSig).arg(sig.macosSig).arg(sig.generic));
  }
}

void DashboardPage::refreshAddonStats() {
  auto &s = SettingsManager::instance();
  QStringList keys = {"chrome", "firefox", "thunderbird"};
  for (auto &k : keys) {
    int det = s.getValue("ext_detected_" + k, 0).toInt();
    int blk = s.getValue("ext_blocked_" + k, 0).toInt();
    auto *detL = findChild<QLabel *>("addonDet_" + k);
    auto *blkL = findChild<QLabel *>("addonBlk_" + k);
    if (detL) detL->setText(tr("Detected: %1").arg(det));
    if (blkL) blkL->setText(tr("Blocked: %1").arg(blk));
  }
}

void DashboardPage::refreshDashboard() {
  updateCardValues();
  refreshStatusAndShields();
  refreshAddonStats();
  updateUpdateBanner();
}

void DashboardPage::refreshShields() {
    refreshStatusAndShields();
}

void DashboardPage::updateStats(int) {
  if (!m_dataLoaded) return;
  updateCardValues();
  updateCloudStatus();
  updateUpdateBanner();
}

void DashboardPage::updateCloudStatus() {
  auto &cs = CloudScanner::instance();
  auto &tm = ThemeManager::instance();

  for (auto &t : m_cards) {
    if (t.key == "VT") {
      bool ok = cs.vtConfigured();
      int cnt = cs.vtDetectionCount();
      t.val->setText(QString(ok ? "\u2713 %1" : "\u2717 %1").arg(cnt));
      t.val->setStyleSheet(
          QString("font-size: 22px; font-weight: 800; color: %1; "
                  "background: transparent;").arg(ok ? tm.color("success") : tm.color("text_muted")));
    } else if (t.key == "MB") {
      bool ok = cs.mbEverWorked();
      int cnt = cs.mbDetectionCount();
      t.val->setText(QString(ok ? "\u2713 %1" : "\u2717 %1").arg(cnt));
      t.val->setStyleSheet(
          QString("font-size: 22px; font-weight: 800; color: %1; "
                  "background: transparent;").arg(ok ? tm.color("success") : tm.color("text_muted")));
    }
  }
}

void DashboardPage::updateUpdateBanner() {
  auto &um = UpdateManager::instance();
  auto status = um.getDatabaseStatus();
  auto date = um.getDatabaseDate();
  auto &tm = ThemeManager::instance();

  if (status == UpdateManager::Updated || status == UpdateManager::Unknown) {
    m_updateBanner->setVisible(false);
    return;
  }

  int daysOld = date.isValid() ? date.daysTo(QDate::currentDate()) : -1;
  bool obsolete = (status == UpdateManager::Obsolete) || daysOld > 90;

  QString icon = obsolete ? "⚠️" : "ℹ️";
  QString severityClr = obsolete ? tm.color("danger") : tm.color("warning");
  QString bgClr = obsolete ? "#4a1a1a" : "#3a3520";

  QString dateStr = date.isValid()
    ? date.toString("yyyy-MM-dd") + QString(" (%1 days old)").arg(daysOld)
    : tr("Unknown");

  QString msg = obsolete
    ? tr("%1 <b>Database is severely outdated!</b><br>"
         "Last update: %2<br>"
         "Virus definitions are obsolete. Update immediately.<br>"
         "<a href='update' style='color: %3; font-weight: bold;'>Click here to update →</a>")
    : tr("%1 <b>Database may be outdated</b><br>"
         "Last update: %2<br>"
         "<a href='update' style='color: %3;'>Update now →</a>");

  m_updateBanner->setText(msg.arg(icon, dateStr, tm.color("accent")));
  m_updateBanner->setStyleSheet(
    QString("QLabel { background: %1; color: %2; border: none; "
            "border-radius: 8px; padding: 12px 16px; "
            "font-size: 12px; line-height: 1.5; }").arg(bgClr, severityClr));
  m_updateBanner->setVisible(true);

  // Disconnect old link handler and reconnect
  disconnect(m_updateBanner, &QLabel::linkActivated, nullptr, nullptr);
  connect(m_updateBanner, &QLabel::linkActivated, this, [this](const QString &link) {
    if (link == "update") emit requestUpdateDB();
  });
}

void DashboardPage::setProtectionStatus(bool secure) {
    auto &tm = ThemeManager::instance();
    auto *shieldIcon = findChild<QLabel *>("dashStatusTitle");
    if (shieldIcon) {
        shieldIcon->setText(secure ? tr("You Are Protected") : tr("System At Risk"));
        shieldIcon->setStyleSheet(
            QString("font-size: 20px; font-weight: 700; color: %1; background: transparent;")
                .arg(secure ? tm.color("success") : tm.color("danger")));
    }
    auto *stDesc = findChild<QLabel *>("dashStatusDesc");
    if (stDesc) {
        stDesc->setText(secure ? tr("All security layers active. No threats detected.")
                               : tr("Protection disabled."));
    }
}
void DashboardPage::setStatusColor(const QString &color) {
    auto &tm = ThemeManager::instance();
    auto *shieldIcon = findChild<QLabel *>("dashStatusTitle");
    if (shieldIcon) {
        shieldIcon->setStyleSheet(
            QString("font-size: 20px; font-weight: 700; color: %1; background: transparent;")
                .arg(color.isEmpty() ? tm.color("text_primary") : color));
    }
}
void DashboardPage::addActivityPoint(int count) {
    if (count <= 0) return;
    auto *stDesc = findChild<QLabel *>("dashStatusDesc");
    if (!stDesc) return;
    stDesc->setText(tr("Real-time activity: %1 recent events").arg(count));
}
void DashboardPage::refreshStatusAndShields() {
  auto &tm = ThemeManager::instance();
  QString success = tm.color("success");
  QString danger = tm.color("danger");
  QString warningClr = tm.color("warning");

  int score = calcProtectionScore();
  bool rt = SettingsManager::instance().getRealTimeProtectionEnabled();
  QString clr = score >= 80 ? success : score >= 50 ? warningClr : danger;

  auto *scVal = findChild<QLabel *>("dashScoreVal");
  if (scVal) {
    scVal->setText(QString("%1%").arg(score));
    scVal->setStyleSheet(
        QString("font-size: 30px; font-weight: 900; color: %1; "
                "background: transparent;").arg(clr));
  }
  auto *stTitle = findChild<QLabel *>("dashStatusTitle");
  if (stTitle) {
    stTitle->setText(rt ? tr("You Are Protected") : tr("System At Risk"));
    stTitle->setStyleSheet(
        QString("font-size: 20px; font-weight: 700; color: %1; "
                "background: transparent;").arg(rt ? success : danger));
  }
  auto *stDesc = findChild<QLabel *>("dashStatusDesc");
  if (stDesc) {
    stDesc->setText(rt ? tr("All security layers active. No threats detected.")
                       : tr("Protection disabled."));
  }
  for (int i = 0; i < m_shieldLayout->count(); ++i) {
    auto *it = m_shieldLayout->itemAt(i);
    if (!it || !it->widget()) continue;
    auto *btn = qobject_cast<QPushButton *>(it->widget());
    if (!btn || !btn->property("shieldKey").isValid()) continue;
    QString k = btn->property("shieldKey").toString();
    bool on = k == "realTime" ? SettingsManager::instance().getRealTimeProtectionEnabled()
            : k == "process"  ? SettingsManager::instance().getProcessMonitoringEnabled()
            : k == "heuristic"? SettingsManager::instance().getHeuristicEnabled()
            :                   SettingsManager::instance().getCloudEnabled();
    btn->setChecked(on);

    QString statusText;
    if (k == "cloud") {
      if (!on) {
        statusText = tr("OFF");
        btn->setStyleSheet(
            QString("QPushButton { background: transparent; border: 2px solid %1; "
                    "border-radius: 18px; padding: 12px 24px; font-size: 14px; "
                    "font-weight: 700; color: %1; }"
                    "QPushButton:hover { background: %3; }")
                .arg(tm.color("text_muted"), tm.color("border")));
      } else {
        bool vtOk = CloudScanner::vtConfigured();
        bool mbOk = CloudScanner::mbEverWorked();
        if (vtOk && mbOk) {
          statusText = tr("PROTECTED");
          btn->setStyleSheet(
              QString("QPushButton { background: transparent; border: 2px solid %1; "
                      "border-radius: 18px; padding: 12px 24px; font-size: 14px; "
                      "font-weight: 700; color: %1; }"
                      "QPushButton:hover { background: %3; }"
                      "QPushButton:checked { background: %1; color: %2; }")
                  .arg(tm.color("success"), tm.color("bg_primary"), tm.color("border")));
        } else if (!vtOk) {
          statusText = tr("NO API KEY");
          btn->setStyleSheet(
              QString("QPushButton { background: transparent; border: 2px solid %1; "
                      "border-radius: 18px; padding: 12px 24px; font-size: 14px; "
                      "font-weight: 700; color: %1; }"
                      "QPushButton:hover { background: %3; }"
                      "QPushButton:checked { background: %1; color: %2; }")
                  .arg(tm.color("warning"), tm.color("bg_primary"), tm.color("border")));
        } else {
          statusText = tr("LIMITED");
          btn->setStyleSheet(
              QString("QPushButton { background: transparent; border: 2px solid %1; "
                      "border-radius: 18px; padding: 12px 24px; font-size: 14px; "
                      "font-weight: 700; color: %1; }"
                      "QPushButton:hover { background: %3; }"
                      "QPushButton:checked { background: %1; color: %2; }")
                  .arg(tm.color("warning"), tm.color("bg_primary"), tm.color("border")));
        }
      }
      btn->setText(QString("  %1  %2")
                       .arg(btn->property("shieldName").toString(), statusText));
    } else {
      btn->setText(QString("  %1  %2")
                       .arg(btn->property("shieldName").toString(),
                            on ? tr("ON") : tr("OFF")));
    }
  }
}

void DashboardPage::reloadTheme() {
  auto &tm = ThemeManager::instance();
  auto C = [&](const QString &k) { return tm.color(k); };
  auto adj = [&](const QString &h) { return adjustColor(h, 0.15); };
  const QString accent = C("accent");
  const QString text = C("text_primary");
  const QString textSec = C("text_secondary");
  const QString textMuted = C("text_muted");
  const QString success = C("success");
  const QString danger = C("danger");
  const QString warningClr = C("warning");
  const QString cardBg = C("bg_secondary");
  const QString border = C("border");

  // Card backgrounds
  auto setCard = [&](const QString &name) {
    auto *w = findChild<QWidget *>(name);
    if (w) w->setStyleSheet(
        QString("background: %1; border-radius: 10px;").arg(adj(cardBg)));
  };
  setCard("dashCardStatus");
  setCard("dashCardStats");
  setCard("dashCardShields");
  setCard("dashCardAddons");

  // Section headers
  auto setSec = [&](const QString &name) {
    auto *l = findChild<QLabel *>(name);
    if (l) l->setStyleSheet(
        QString("font-size: 12px; font-weight: 700; letter-spacing: 2px; "
                "color: %1; background: transparent; "
                "border-left: 3px solid %2; "
                "padding: 10px 0 6px 18px; margin: 0;").arg(textMuted, accent));
  };
  setSec("secStatus");
  setSec("secStats");
  setSec("secShields");
  setSec("secAddons");

  // Title
  auto *dt = findChild<QLabel *>("dashTitle");
  if (dt) dt->setStyleSheet(
      QString("font-size: 22px; font-weight: 800; color: %1;").arg(text));

  // Gear button
  auto *gb = findChild<QPushButton *>("gearBtn");
  if (gb) gb->setStyleSheet(
      QString("QPushButton { background: transparent; border: none; }"
              "QPushButton:hover { background: %1; border-radius: 6px; }")
          .arg(adjustColor(border, 0.3)));

  // Stat values
  for (auto &c : m_cards) {
    if (c.val) c.val->setStyleSheet(
        QString("font-size: 22px; font-weight: 800; color: %1; background: transparent;")
            .arg(c.key == "SCANS" ? accent : c.key == "THREATS" ? danger : c.key == "QUARANTINE" ? warningClr : success));
    if (c.ttl) c.ttl->setStyleSheet(
        QString("font-size: 10px; font-weight: 700; color: %1; letter-spacing: 2px; background: transparent;").arg(textMuted));
  }

  // Shield buttons
  for (int i = 0; i < m_shieldLayout->count(); ++i) {
    auto *it = m_shieldLayout->itemAt(i);
    if (!it || !it->widget()) continue;
    auto *btn = qobject_cast<QPushButton *>(it->widget());
    if (!btn || !btn->property("shieldKey").isValid()) continue;
    btn->setStyleSheet(
        QString("QPushButton { background: transparent; border: 2px solid %1; "
                "border-radius: 18px; padding: 12px 24px; font-size: 14px; "
                "font-weight: 700; color: %2; }"
                "QPushButton:hover { background: %3; border-color: %4; }"
                "QPushButton:checked { background: %4; border-color: %4; color: %5; }")
            .arg(textMuted, textSec, adjustColor(border, 0.2), success, text));
  }

  // Addon panels
  QStringList aKeys = {"chrome", "firefox", "thunderbird"};
  for (auto &k : aKeys) {
    auto *nm = findChild<QLabel *>("addonName_" + k);
    if (nm) nm->setStyleSheet(
        QString("font-size: 13px; font-weight: 700; color: %1; background: transparent;").arg(text));
    auto *det = findChild<QLabel *>("addonDet_" + k);
    if (det) det->setStyleSheet(
        QString("font-size: 11px; font-weight: 600; color: %1; background: transparent;").arg(danger));
    auto *blk = findChild<QLabel *>("addonBlk_" + k);
    if (blk) blk->setStyleSheet(
        QString("font-size: 11px; font-weight: 600; color: %1; background: transparent;").arg(success));
  }

  // Menu
  QMenu *menu = gb ? gb->menu() : nullptr;
  if (menu) {
    menu->setStyleSheet(
        QString("QMenu { background: %1; padding: 6px; }"
                "QMenu::item { padding: 8px 28px; color: %2; font-size: 13px; }"
                "QMenu::item:selected { background: %3; }"
                "QMenu::item:checked { font-weight: bold; }")
            .arg(cardBg, textSec, accent));
  }

  // Dynamic status + shield colors
  refreshStatusAndShields();
  refreshAddonStats();
}
