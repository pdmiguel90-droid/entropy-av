// SPDX-License-Identifier: GPL-3.0-or-later

#include "AboutPage.hpp"
#include "BannerWidget.hpp"
#include "CloudSignatureManager.hpp"
#include "HeuristicLearner.hpp"
#include "IntegrityBaseline.hpp"
#include "SignatureDatabase.hpp"
#include "ThemeManager.hpp"
#include "ui_AboutPage.h"

#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QDesktopServices>
#include <QFile>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QLocale>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QScrollArea>
#include <QStackedWidget>
#include <QSvgRenderer>
#include <QTextBrowser>
#include <QUrl>
#include <QVBoxLayout>

// ── Help content helpers ─────────────────────────────────────────────────────

struct HelpTopic {
  QString title;
  QString html;
};

static QVector<HelpTopic> helpTopics() {
  return {
    {QObject::tr("Getting Started"),
     QObject::tr(
       "<h2>Getting Started</h2>"
       "<p>Entropy-AV runs as a system tray application. After installation:</p>"
       "<ol>"
       "<li>Launch <b>Entropy-AV</b> from your application menu</li>"
       "<li>The shield icon appears in your system tray</li>"
       "<li>Open the <b>Dashboard</b> to see your protection status</li>"
       "<li>Run a <b>Quick Scan</b> from the Dashboard to verify operation</li>"
       "<li>Open <b>Settings</b> to configure real-time protection</li>"
       "</ol>"
       "<p>USB devices are monitored automatically. When you plug in a drive, "
       "Entropy-AV prompts you to scan it.</p>"
        "<p><b>Navigation:</b> Use the sidebar on the left to switch between "
        "Dashboard, Scan Dashboard, Scanner, Protection, Tools, Settings, "
        "Network, Sandbox, and this About page.</p>"
        "<p><b>Sidebar badges:</b> A coloured dot next to a sidebar item "
        "indicates attention needed — scanning in progress (Scan Dashboard), "
        "protection disabled (Protection), files in quarantine (Tools), "
        "network anomalies (Network), or threats in logs (Logs).</p>"
        "<p><b>Notification bell:</b> The bell icon in the page header "
        "gathers all alerts — threats, network anomalies, and update results — "
        "in a single popup. Each notification can be dismissed, and process "
        "anomalies can be marked safe directly from the popup.</p>"
     )},
    {QObject::tr("Scanning"),
     QObject::tr(
       "<h2>Scanning</h2>"
       "<p>Four scan types are available:</p>"
       "<table>"
       "<tr><td><b>Quick Scan</b></td><td>Scans common infection vectors "
       "(/tmp, ~/Downloads, running processes)</td></tr>"
       "<tr><td><b>Full Scan</b></td><td>Scans the entire filesystem</td></tr>"
       "<tr><td><b>Custom Scan</b></td><td>Select specific files or "
       "directories</td></tr>"
       "<tr><td><b>Process Scan</b></td><td>Scans all running processes</td></tr>"
       "</table>"
       "<p>Scans use a multi-layered approach:</p>"
       "<ol>"
       "<li><b>Signature detection</b> — Aho-Corasick pattern matching against "
       "ClamAV CVD data</li>"
       "<li><b>Heuristic analysis</b> — 19-feature Naive Bayes classifier</li>"
       "<li><b>Cloud triangulation</b> — SHA256 checked against VirusTotal, "
        "MalwareBazaar, and CIRCL</li>"
        "<li><b>Integrity baseline</b> — Known-good system binaries are "
        "skipped during process scans, avoiding redundant cloud lookups. "
        "A hash mismatch triggers an integrity violation alert.</li>"
        "</ol>"
        "<p>Results appear in the <b>Scan Dashboard</b>. Threats can be "
        "quarantined, deleted, or sent to the sandbox.</p>"
        "<p>Log entries in the <b>Logs</b> page support a right-click context "
        "menu with <b>Mark as Safe</b> — adds the process path to the "
        "whitelist so future detections are suppressed.</p>"
     )},
    {QObject::tr("Real-time Protection"),
     QObject::tr(
       "<h2>Real-time Protection</h2>"
       "<p>Entropy-AV monitors your system in real time through two mechanisms:</p>"
       "<h3>USB Device Monitoring</h3>"
       "<p>Uses <b>libudev</b> to detect USB storage devices as they are "
       "plugged in. Configurable to auto-scan or prompt before scanning.</p>"
       "<h3>Filesystem Protection (fanotify)</h3>"
       "<p>Uses the Linux <b>fanotify</b> API to intercept file access events "
       "in real time. Requires <code>CAP_SYS_ADMIN</code> for full permission "
       "event monitoring. Falls back to notification-only mode without "
       "elevated privileges.</p>"
       "<p>Enable or disable real-time protection in <b>Settings → "
       "Protection</b>.</p>"
       "<p><b>Note:</b> fanotify requires Linux kernel 5.1+ for "
       "FAN_CLASS_CONTENT support.</p>"
     )},
    {QObject::tr("Cloud Intelligence"),
     QObject::tr(
       "<h2>Cloud Intelligence</h2>"
       "<p>Entropy-AV queries multiple cloud threat intelligence sources to "
       "enrich detection:</p>"
       "<ul>"
       "<li><b><a href=\"https://www.virustotal.com\">VirusTotal</a></b> — "
       "Aggregated results from 70+ anti-malware engines. Limited to 4 "
       "requests/minute (free API key required).</li>"
       "<li><b><a href=\"https://bazaar.abuse.ch\">MalwareBazaar</a></b> — "
       "Community malware sample sharing platform. Used for periodic threat "
       "feed (every 6 hours) and on-demand hash lookup.</li>"
       "<li><b><a href=\"https://circl.lu\">CIRCL Hashlookup</a></b> — "
       "Luxembourg CERT hash database. No API key required.</li>"
       "</ul>"
       "<p>Hash <b>triangulation</b> queries all three sources in parallel "
       "and consolidates results (0/3 = low confidence, 3/3 = high confidence). "
       "Results are cached in SQLite to avoid redundant queries.</p>"
       "<p>Configure API keys in <b>Tools → Threat Intelligence</b>.</p>"
     )},
    {QObject::tr("Sandbox Analysis"),
     QObject::tr(
       "<h2>Sandbox Analysis</h2>"
       "<p>Files flagged as suspicious can be executed in an isolated "
       "<b>bubblewrap</b> sandbox with <b>strace</b> syscall tracing for "
       "behavioural analysis.</p>"
       "<p>Available actions:</p>"
       "<ul>"
       "<li><b>Run in Sandbox</b> — from Scan Results dialog or Quarantine "
       "Manager</li>"
       "<li><b>Batch analysis</b> — up to 20 files processed sequentially</li>"
       "</ul>"
       "<p>Analysis captures:</p>"
       "<ul>"
       "<li>Files accessed during execution</li>"
       "<li>Network connection attempts</li>"
       "<li>Child processes spawned</li>"
       "<li>Files written to disk</li>"
       "<li>Signals received</li>"
       "<li>Full strace log</li>"
       "</ul>"
       "<p><b>Requirements:</b> bubblewrap and strace must be installed. "
       "The sandbox runs with <code>--seccomp 10</code> and denies network "
       "access by default.</p>"
       "<p>Results are displayed in the <b>Sandbox</b> page (sidebar item 6).</p>"
     )},
    {QObject::tr("Network Monitor"),
     QObject::tr(
       "<h2>Network Monitor</h2>"
       "<p>The Network Monitor tracks all active TCP and UDP connections "
       "on the system. It provides:</p>"
       "<ul>"
       "<li><b>Real-time connection table</b> — Process name, PID, remote "
       "address, port, protocol, and connection state</li>"
       "<li><b>Anomaly detection</b> — Flags suspicious processes based on "
       "connection patterns</li>"
       "<li><b>Excessive connections</b> — Processes with 15 or more "
       "concurrent connections are flagged automatically</li>"
       "<li><b>Right-click whitelist</b> — Mark a process as safe from "
       "the context menu or notification popup</li>"
       "</ul>"
       "<p>Access the Network Monitor from the sidebar. Alerts appear in "
       "the notification bell and as badge dots on the sidebar icon.</p>"
     )},
    {QObject::tr("Browser Extensions"),
     QObject::tr(
       "<h2>Browser Extensions</h2>"
       "<p>Entropy-AV provides browser extensions for Chrome, Firefox, and "
       "Thunderbird that communicate with the native application through "
       "<b>Native Messaging</b>.</p>"
       "<h3>Features</h3>"
       "<ul>"
       "<li><b>Download scanning</b> — Automatically scans downloaded files "
       "using the native host</li>"
       "<li><b>URL reputation check</b> — Checks suspicious URLs against the "
       "local URLhaus database before download</li>"
       "<li><b>Anti-phishing</b> — Detects password forms submitting to "
       "cross-domain URLs and homograph attacks</li>"
       "<li><b>Search result rating</b> — Shows green/red dots next to "
       "Google, Bing, and DuckDuckGo search results</li>"
       "</ul>"
       "<p>Extension icons show threat count badges. Click the icon to view "
       "recent activity and protection status. Click individual log entries "
       "for full details (SHA256, source, risk score).</p>"
       "<p>Installation instructions are available in <b>Tools → Browser "
       "Extension</b>.</p>"
     )},
    {QObject::tr("Troubleshooting"),
     QObject::tr(
       "<h2>Troubleshooting</h2>"
       "<h3>fanotify not working</h3>"
       "<p>fanotify permission events require <code>CAP_SYS_ADMIN</code>. "
       "Run Entropy-AV with elevated privileges or use "
       "<code>sudo setcap cap_sys_admin+ep /usr/bin/entropy-av</code>.</p>"
       "<h3>Database not loading</h3>"
       "<p>ClamAV CVD files must be present. Run <b>Settings → Update → "
       "Update Now</b> to download signature databases. Alternatively, place "
       "<code>main.cvd</code> and <code>daily.cvd</code> in "
       "<code>~/.local/share/Entropy-AV/db/</code>.</p>"
       "<h3>USB device not detected</h3>"
       "<p>Ensure <b>libudev</b> is installed. Check that your user is in "
       "the <code>plugdev</code> group: "
       "<code>sudo usermod -aG plugdev $USER</code>. Log out and back in.</p>"
       "<h3>Browser extension not connecting</h3>"
       "<p>Ensure the native messaging host is properly installed. The "
       "manifest file must be at <code>/etc/opt/chrome/native-messaging-hosts/"
       "com.entropyav.scanner.json</code> (Chrome) or "
       "<code>/usr/lib/mozilla/native-messaging-hosts/"
       "com.entropyav.scanner.json</code> (Firefox).</p>"
       "<p>Verify the native host binary exists at the path specified in the "
       "manifest and has execute permissions.</p>"
     )},
    {QObject::tr("Keyboard Shortcuts"),
     QObject::tr(
       "<h2>Keyboard Shortcuts</h2>"
       "<table>"
       "<tr><td><b>Ctrl+Q</b></td><td>Quit application</td></tr>"
       "<tr><td><b>Ctrl+S</b></td><td>Start a quick scan</td></tr>"
       "<tr><td><b>Ctrl+P</b></td><td>Open Protection settings</td></tr>"
       "<tr><td><b>Esc</b></td><td>Close current dialog or panel</td></tr>"
       "<tr><td><b>F1</b></td><td>Open this help page</td></tr>"
       "</table>"
     )},
    {QObject::tr("About Entropy-AV"),
     QObject::tr(
       "<h2>About Entropy-AV</h2>"
       "<p><b>Entropy-AV</b> is an open-source multi-layered security suite "
       "for Linux, licensed under the <b>GNU General Public License v3</b>.</p>"
       "<p>It provides protection against malware, USB-borne threats, and "
       "supply-chain attacks through signature detection, heuristic analysis, "
       "cloud threat triangulation, sandboxed behavioural analysis, self-learning "
       "Bayesian classification, real-time filesystem monitoring, and browser "
       "extension-based web protection.</p>"
       "<p><b>Repository:</b> <a href=\"https://github.com/pdmiguel90-droid/entropy-av\">"
       "github.com/pdmiguel90-droid/entropy-av</a></p>"
       "<p><b>Telegram:</b> <a href=\"https://t.me/aLunarFox\">t.me/aLunarFox</a></p>"
       "<p><b>Report issues:</b> <a href=\"https://github.com/pdmiguel90-droid/entropy-av/issues\">"
       "github.com/pdmiguel90-droid/entropy-av/issues</a></p>"
       "<p>Signature databases provided by ClamAV (GPLv2). This product uses "
       "ClamAV signature data but is not affiliated with or endorsed by the "
       "ClamAV project.</p>"
     )}
  };
}

// ── Utility ──────────────────────────────────────────────────────────────────

static QWidget *sectionCard(const QString &bgCard) {
  auto *c = new QWidget();
  c->setStyleSheet(QString("background: %1; border-radius: 8px;").arg(bgCard));
  return c;
}

static QWidget *rowLabel(const QString &text, const QString &color,
                         const QString &bgCard, bool bold = false) {
  auto *w = new QWidget();
  w->setStyleSheet(QString("background: %1; border-radius: 4px;").arg(bgCard));
  auto *l = new QHBoxLayout(w);
  l->setContentsMargins(14, 6, 14, 6);
  auto *lb = new QLabel(text);
  lb->setWordWrap(true);
  lb->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent; "
                            "font-weight: %2;").arg(color).arg(bold ? "700" : "400"));
  l->addWidget(lb);
  return w;
}

static QWidget *makeScrollPage(QWidget *content, const QString &bg) {
  auto *scrollArea = new QScrollArea();
  scrollArea->setFrameShape(QFrame::NoFrame);
  scrollArea->setWidgetResizable(true);
  scrollArea->setWidget(content);
  scrollArea->setStyleSheet(QString("QScrollArea { background: %1; }").arg(bg));
  scrollArea->viewport()->setStyleSheet(QString("background: %1;").arg(bg));

  auto *outer = new QWidget();
  outer->setStyleSheet(QString("background: %1;").arg(bg));
  auto *outerL = new QVBoxLayout(outer);
  outerL->setContentsMargins(0, 0, 0, 0);
  outerL->addWidget(scrollArea);
  return outer;
}

// ── Constructor ──────────────────────────────────────────────────────────────

AboutPage::AboutPage(QWidget *parent)
    : QWidget(parent), ui(new Ui::AboutPage) {
  ui->setupUi(this);

  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString bgCard = tm.color("bg_secondary");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString accent = tm.color("accent");
  const QString border = tm.color("border");

  // Delete the old tabWidget and its layout, re-use outer layout
  delete ui->tabWidget;
  ui->tabWidget = nullptr;

  auto *outerLayout = qobject_cast<QVBoxLayout *>(layout());
  outerLayout->setContentsMargins(0, 0, 0, 0);
  outerLayout->setSpacing(0);

  // Banner
  auto *banner = new BannerWidget();
  banner->setFixedHeight(80);

  // Sidebar
  m_sidebar = new QListWidget();
  m_sidebar->setObjectName("aboutSidebar");
  m_sidebar->setFixedWidth(180);
  m_sidebar->setCursor(Qt::PointingHandCursor);
  m_sidebar->setStyleSheet(QString(
    "QListWidget { background: %1; border: none; border-right: 1px solid %2; "
    "padding: 8px 0; }"
    "QListWidget::item { color: %3; padding: 10px 16px; font-size: 13px; "
    "border: none; }"
    "QListWidget::item:selected { background: %4; color: %5; font-weight: 700; "
    "border-left: 3px solid %5; }"
    "QListWidget::item:hover:!selected { background: %6; }"
  ).arg(bg, border, textSec, QColor(bgCard).lighter(112).name(), accent, bgCard));

  QStringList sections = {
    tr("Overview"), tr("Features"), tr("Architecture"),
    tr("Statistics"), tr("Technologies"), tr("Help"), tr("Donate")
  };
  for (const auto &s : sections)
    m_sidebar->addItem(s);

  // Stack
  m_stack = new QStackedWidget();
  m_stack->setStyleSheet(QString("background: %1;").arg(bg));

  m_stack->addWidget(buildOverviewPage());
  m_stack->addWidget(buildFeaturesPage());
  m_stack->addWidget(buildArchitecturePage());
  m_stack->addWidget(buildStatsPage());
  m_stack->addWidget(buildTechPage());
  m_stack->addWidget(buildHelpPage());
  m_stack->addWidget(buildDonatePage());

  connect(m_sidebar, &QListWidget::currentRowChanged, m_stack, &QStackedWidget::setCurrentIndex);
  m_sidebar->setCurrentRow(0);

  // Layout: banner + (sidebar | stack)
  auto *body = new QWidget();
  body->setStyleSheet(QString("background: %1;").arg(bg));
  auto *bodyL = new QHBoxLayout(body);
  bodyL->setContentsMargins(0, 0, 0, 0);
  bodyL->setSpacing(0);
  bodyL->addWidget(m_sidebar);
  bodyL->addWidget(m_stack, 1);

  outerLayout->addWidget(banner);
  outerLayout->addWidget(body, 1);

  m_statsTimer.setInterval(15000);
  connect(&m_statsTimer, &QTimer::timeout, this, &AboutPage::refreshStats);
  m_statsTimer.start();

  connect(&ThemeManager::instance(), &ThemeManager::themeChanged, this, &AboutPage::reloadTheme);

  refreshStats();
}

AboutPage::~AboutPage() { delete ui; }

// ── Section: Overview ────────────────────────────────────────────────────────

QWidget *AboutPage::buildOverviewPage() {
  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString accent = tm.color("accent");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString bgCard = tm.color("bg_secondary");

  auto *container = new QWidget();
  auto *outerL = new QVBoxLayout(container);
  outerL->setContentsMargins(0, 0, 0, 0);
  outerL->setSpacing(0);

  auto *scrollContent = new QWidget();
  auto *lyt = new QVBoxLayout(scrollContent);
  lyt->setContentsMargins(25, 20, 25, 25);
  lyt->setSpacing(15);

  auto *card = sectionCard(bgCard);
  auto *cl = new QVBoxLayout(card);
  cl->setContentsMargins(20, 16, 20, 16);
  cl->setSpacing(8);

  auto *title = new QLabel(tr("Overview"));
  title->setStyleSheet(QString("font-size: 17px; font-weight: 800; color: %1; "
                               "background: transparent;").arg(accent));
  cl->addWidget(title);

  auto *desc = new QLabel(
    tr("Entropy-AV is a multi-layered security suite for Linux. "
       "It protects against malware, USB-borne threats, and supply-chain "
       "attacks through signature detection, heuristic analysis, cloud "
       "threat triangulation, sandboxed behavioural analysis, self-learning "
       "Bayesian classification, and real-time filesystem monitoring "
       "with fanotify.\n\n"
       "Open-source (GPLv3). Built with C++17 and Qt 6."));
  desc->setWordWrap(true);
  desc->setStyleSheet(QString("font-size: 13px; color: %1; line-height: 1.7; "
                              "background: transparent;").arg(textSec));
  cl->addWidget(desc);

  // Quick stats row
  auto *statsRow = new QWidget();
  statsRow->setStyleSheet(QString("background: transparent;"));
  auto *statsLyt = new QHBoxLayout(statsRow);
  statsLyt->setContentsMargins(0, 8, 0, 0);
  statsLyt->setSpacing(10);

  m_statValueLabels.clear();

  struct StatTile { QString name; };
  const StatTile tiles[] = {
    {tr("Signatures")}, {tr("Cloud Feeds")}, {tr("Triangulations")},
    {tr("Trained")}, {tr("Monitored")}
  };
  for (const auto &t : tiles) {
    auto *tile = new QWidget();
    tile->setStyleSheet(QString("background: %1; border-radius: 6px;")
                            .arg(QColor(bgCard).lighter(110).name()));
    auto *tl = new QVBoxLayout(tile);
    tl->setContentsMargins(12, 10, 12, 10);
    tl->setSpacing(2);
    tl->setAlignment(Qt::AlignCenter);
    auto *vl = new QLabel("—");
    vl->setAlignment(Qt::AlignCenter);
    vl->setStyleSheet(QString("font-size: 18px; font-weight: 800; color: %1; "
                              "background: transparent;").arg(accent));
    auto *nl = new QLabel(t.name);
    nl->setAlignment(Qt::AlignCenter);
    nl->setStyleSheet(QString("font-size: 10px; color: %1; background: transparent;")
                          .arg(textSec));
    m_statValueLabels.append(vl);
    tl->addWidget(vl);
    tl->addWidget(nl);
    statsLyt->addWidget(tile);
  }

  cl->addWidget(statsRow);
  lyt->addWidget(card);
  lyt->addStretch();

  return makeScrollPage(scrollContent, bg);
}

// ── Section: Features ────────────────────────────────────────────────────────

QWidget *AboutPage::buildFeaturesPage() {
  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString accent = tm.color("accent");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString bgCard = tm.color("bg_secondary");

  auto *scrollContent = new QWidget();
  auto *lyt = new QVBoxLayout(scrollContent);
  lyt->setContentsMargins(25, 20, 25, 25);
  lyt->setSpacing(15);

  auto *card = sectionCard(bgCard);
  auto *cl = new QVBoxLayout(card);
  cl->setContentsMargins(20, 16, 20, 16);
  cl->setSpacing(10);

  auto *title = new QLabel(tr("Features"));
  title->setStyleSheet(QString("font-size: 17px; font-weight: 800; color: %1; "
                               "background: transparent;").arg(accent));
  cl->addWidget(title);

  struct Cat { QString name; QStringList items; };
  const Cat cats[] = {
    {tr("Detection"),
     {tr("Multi-engine signature scanning (ClamAV CVD data)"),
      tr("Heuristic analysis with 19 binary features"),
      tr("Self-learning Bayesian classifier with feedback loop"),
      tr("Cross-platform threat detection (Win/macOS on Linux)"),
      tr("Aho-Corasick multi-pattern matching engine (101K+ patterns)")}},
    {tr("Protection & Intelligence"),
     {tr("Real-time USB monitoring via libudev"),
      tr("fanotify filesystem access protection"),
      tr("Hash triangulation (VT + MalwareBazaar + CIRCL)"),
      tr("MalwareBazaar periodic threat feed (6h)"),
      tr("Process monitoring with memory scanning"),
      tr("Supply-chain attack detection via integrity baseline"),
      tr("Excessive connections detection (≥15 concurrent per process)")}},
    {tr("Analysis & Management"),
     {tr("Sandboxed behavioural analysis (bubblewrap + strace)"),
      tr("Cloud batch hash scanning"),
      tr("Threat intelligence dashboard"),
      tr("Quarantine management with restore and delete"),
      tr("Scan history with per-scan dashboard"),
      tr("Browser extension with anti-phishing and search rating")}},
    {tr("User Interface"),
     {tr("Notification center with bell icon for threats and alerts"),
      tr("Sidebar badges for scan, protection, quarantine, and threat status"),
      tr("Mark as Safe on any log entry (right-click context menu)"),
      tr("Section headers toggle on Dashboard with card visibility"),
      tr("Signature counts unified as local + cloud = total")}},
  };

  for (const auto &cat : cats) {
    auto *cl2 = new QLabel(cat.name);
    cl2->setStyleSheet(QString("font-size: 12px; font-weight: 700; color: %1; "
                               "padding: 4px 0 0 0; background: transparent;").arg(accent));
    cl->addWidget(cl2);
    for (const auto &f : cat.items)
      cl->addWidget(rowLabel(f, textSec, bgCard));
  }

  lyt->addWidget(card);
  lyt->addStretch();
  return makeScrollPage(scrollContent, bg);
}

// ── Section: Architecture ────────────────────────────────────────────────────

QWidget *AboutPage::buildArchitecturePage() {
  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString accent = tm.color("accent");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString bgCard = tm.color("bg_secondary");

  auto *scrollContent = new QWidget();
  auto *lyt = new QVBoxLayout(scrollContent);
  lyt->setContentsMargins(25, 20, 25, 25);
  lyt->setSpacing(15);

  auto *card = sectionCard(bgCard);
  auto *cl = new QVBoxLayout(card);
  cl->setContentsMargins(20, 16, 20, 16);
  cl->setSpacing(10);

  auto *title = new QLabel(tr("Architecture Pipeline"));
  title->setStyleSheet(QString("font-size: 17px; font-weight: 800; color: %1; "
                               "background: transparent;").arg(accent));
  cl->addWidget(title);

  struct Layer { QString name; QString desc; };
  const Layer layers[] = {
    {tr("1. Real-time Monitoring"),
     tr("USB hotplug events via libudev + fanotify filesystem watches "
        "for on-access threat blocking.")},
    {tr("2. Signature Detection"),
     tr("Multi-pattern matching (Aho-Corasick) against ClamAV CVD data. "
        "First pass for known threats.")},
    {tr("3. Heuristic Analysis"),
     tr("19-feature Naive Bayes classifier extracting file attributes "
        "(location, entropy, packing, network, sandbox signals).")},
    {tr("4. Cloud Triangulation"),
     tr("SHA256 checked against VirusTotal, MalwareBazaar, and CIRCL "
        "in parallel. Results cached in SQLite.")},
    {tr("5. Deep Analysis"),
     tr("Suspicious files executed in bubblewrap sandbox with strace "
        "syscall tracing. Behavioural verdict.")},
    {tr("6. Self-Learning"),
     tr("User quarantine/ignore verdicts feed back into the Bayesian "
        "model, improving future detection.")},
    {tr("7. Integrity Baseline"),
     tr("SHA256 baseline of system ELF binaries. Alerts on unexpected "
        "changes outside maintenance windows (supply-chain defence).")},
  };

  for (const auto &l : layers) {
    auto *row = new QWidget();
    row->setStyleSheet(QString("background: %1; border-radius: 6px;")
                           .arg(QColor(bgCard).lighter(108).name()));
    auto *h = new QVBoxLayout(row);
    h->setContentsMargins(16, 8, 16, 8);
    h->setSpacing(3);
    auto *nm = new QLabel(l.name);
    nm->setStyleSheet(QString("font-size: 12px; font-weight: 700; color: %1; "
                              "background: transparent;").arg(accent));
    auto *d = new QLabel(l.desc);
    d->setWordWrap(true);
    d->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent;")
                         .arg(textSec));
    h->addWidget(nm);
    h->addWidget(d);
    cl->addWidget(row);
  }

  lyt->addWidget(card);
  lyt->addStretch();
  return makeScrollPage(scrollContent, bg);
}

// ── Section: Statistics ──────────────────────────────────────────────────────

QWidget *AboutPage::buildStatsPage() {
  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString accent = tm.color("accent");
  const QString textSec = tm.color("text_secondary");
  const QString bgCard = tm.color("bg_secondary");

  auto *scrollContent = new QWidget();
  auto *lyt = new QVBoxLayout(scrollContent);
  lyt->setContentsMargins(25, 20, 25, 25);
  lyt->setSpacing(15);

  auto *card = sectionCard(bgCard);
  auto *cl = new QVBoxLayout(card);
  cl->setContentsMargins(20, 16, 20, 16);
  cl->setSpacing(8);

  auto *title = new QLabel(tr("Live Statistics"));
  title->setStyleSheet(QString("font-size: 17px; font-weight: 800; color: %1; "
                               "background: transparent;").arg(accent));
  cl->addWidget(title);

  m_statValueLabels.clear();

  struct StatDef { QString name; };
  const StatDef stats[] = {
    {tr("Total Signatures")},
    {tr("Windows Signatures")},
    {tr("Linux Signatures")},
    {tr("macOS Signatures")},
    {tr("MalwareBazaar Feed")},
    {tr("Triangulation Cache")},
    {tr("Heuristic Model Trained")},
    {tr("Baseline Files Monitored")},
  };

  auto *grid = new QWidget();
  grid->setStyleSheet("background: transparent;");
  auto *gl = new QVBoxLayout(grid);
  gl->setContentsMargins(0, 0, 0, 0);
  gl->setSpacing(4);

  for (const auto &s : stats) {
    auto *item = new QWidget();
    item->setStyleSheet(QString("background: %1; border-radius: 4px;")
                            .arg(QColor(bgCard).lighter(108).name()));
    auto *hl = new QHBoxLayout(item);
    hl->setContentsMargins(14, 6, 14, 6);
    auto *nm = new QLabel(s.name);
    nm->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent;")
                          .arg(textSec));
    auto *vl = new QLabel("—");
    vl->setStyleSheet(QString("font-size: 12px; font-weight: 700; color: %1; "
                              "background: transparent;").arg(accent));
    vl->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    m_statValueLabels.append(vl);
    hl->addWidget(nm, 1);
    hl->addWidget(vl);
    gl->addWidget(item);
  }

  cl->addWidget(grid);
  lyt->addWidget(card);
  lyt->addStretch();
  return makeScrollPage(scrollContent, bg);
}

// ── Section: Technologies ────────────────────────────────────────────────────

QWidget *AboutPage::buildTechPage() {
  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString accent = tm.color("accent");
  const QString textSec = tm.color("text_secondary");
  const QString bgCard = tm.color("bg_secondary");

  auto *scrollContent = new QWidget();
  auto *lyt = new QVBoxLayout(scrollContent);
  lyt->setContentsMargins(25, 20, 25, 25);
  lyt->setSpacing(15);

  auto *card = sectionCard(bgCard);
  auto *cl = new QVBoxLayout(card);
  cl->setContentsMargins(20, 16, 20, 16);
  cl->setSpacing(8);

  auto *title = new QLabel(tr("Technologies"));
  title->setStyleSheet(QString("font-size: 17px; font-weight: 800; color: %1; "
                               "background: transparent;").arg(accent));
  cl->addWidget(title);

  struct TechItem { QString name; QString desc; };
  const TechItem techs[] = {
    {"C++17",             tr("Core language standard")},
    {"Qt 6",              tr("Widgets, Network, SQL, DBus, SVG, Concurrent")},
    {"CMake",             tr("Cross-platform build system")},
    {"libudev",           tr("USB hotplug monitoring")},
    {"fanotify",          tr("Real-time filesystem protection (Linux)")},
    {"SQLite3",           tr("Signature DB, cloud cache, heuristic model, integrity baseline")},
    {"Aho-Corasick",      tr("Multi-pattern matching engine (101K+ patterns)")},
    {"Naive Bayes",       tr("Self-learning heuristic classifier (19 features)")},
    {"Bubblewrap",        tr("Sandboxed execution")},
    {"strace",            tr("Syscall tracing for behavioural analysis")},
    {"ClamAV",            tr("Open-source signature data (CVD)")},
    {"VirusTotal API",    tr("Cloud hash lookup")},
    {"MalwareBazaar API", tr("Malware sample sharing + periodic feed")},
    {"CIRCL Hashlookup",  tr("Luxembourg CERT hash database")},
    {"QtConcurrent",      tr("Async sandbox + background scanning")},
  };

  for (const auto &t : techs) {
    auto *row = new QWidget();
    row->setStyleSheet(QString("background: %1; border-radius: 4px;")
                           .arg(QColor(bgCard).lighter(108).name()));
    auto *h = new QHBoxLayout(row);
    h->setContentsMargins(14, 6, 14, 6);
    auto *nm = new QLabel(t.name);
    nm->setStyleSheet(QString("font-size: 12px; font-weight: 700; color: %1; "
                              "min-width: 130px; background: transparent;").arg(accent));
    auto *d = new QLabel(t.desc);
    d->setWordWrap(true);
    d->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent;")
                         .arg(textSec));
    h->addWidget(nm);
    h->addWidget(d, 1);
    cl->addWidget(row);
  }

  // ClamAV attribution
  auto *attrib = new QLabel(
    tr("Signature databases provided by ClamAV (GPLv2).\n"
       "This product uses ClamAV signature data but is not affiliated\n"
       "with or endorsed by the ClamAV project."));
  attrib->setStyleSheet(QString("font-size: 11px; color: %1; padding: 8px; "
                                "font-style: italic; background: transparent;").arg(tm.color("text_muted")));
  attrib->setWordWrap(true);
  cl->addWidget(attrib);

  lyt->addWidget(card);
  lyt->addStretch();
  return makeScrollPage(scrollContent, bg);
}

// ── Section: Help ────────────────────────────────────────────────────────────

QWidget *AboutPage::buildHelpPage() {
  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString bgCard = tm.color("bg_secondary");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString accent = tm.color("accent");
  const QString border = tm.color("border");

  auto *page = new QWidget();
  page->setStyleSheet(QString("background: %1;").arg(bg));
  auto *hl = new QHBoxLayout(page);
  hl->setContentsMargins(0, 0, 0, 0);
  hl->setSpacing(0);

  // Sidebar
  m_helpNav = new QListWidget();
  m_helpNav->setObjectName("helpNav");
  m_helpNav->setFixedWidth(190);
  m_helpNav->setStyleSheet(QString(
    "QListWidget { background: %1; border: none; border-right: 1px solid %2; "
    "padding: 8px 0; }"
    "QListWidget::item { color: %3; padding: 8px 14px; font-size: 12px; "
    "border: none; }"
    "QListWidget::item:selected { background: %4; color: %5; font-weight: 700; "
    "border-left: 3px solid %5; }"
    "QListWidget::item:hover:!selected { background: %6; }"
  ).arg(bg, border, textSec, QColor(bgCard).lighter(112).name(), accent, bgCard));

  auto topics = helpTopics();
  for (const auto &t : topics)
    m_helpNav->addItem(t.title);

  // Content view
  m_helpView = new QTextBrowser();
  m_helpView->setOpenExternalLinks(true);
  m_helpView->setStyleSheet(QString(
    "QTextBrowser { background: %1; color: %2; border: none; "
    "padding: 16px 20px; font-size: 13px; line-height: 1.6; }"
  ).arg(bg, textSec));

  if (!topics.isEmpty())
    m_helpView->setHtml(topics[0].html);

  connect(m_helpNav, &QListWidget::currentRowChanged, this, [this](int row) {
    auto topics = helpTopics();
    if (row >= 0 && row < topics.size())
      m_helpView->setHtml(topics[row].html);
  });

  hl->addWidget(m_helpNav);
  hl->addWidget(m_helpView, 1);
  return page;
}

// ── Section: Donate ──────────────────────────────────────────────────────────

QWidget *AboutPage::buildDonatePage() {
  auto &tm = ThemeManager::instance();
  const QString bg = tm.color("bg_primary");
  const QString accent = tm.color("accent");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString bgCard = tm.color("bg_secondary");
  const QString border = tm.color("border");

  auto *scrollContent = new QWidget();
  auto *lyt = new QVBoxLayout(scrollContent);
  lyt->setContentsMargins(25, 20, 25, 25);
  lyt->setSpacing(15);

  auto *card = sectionCard(bgCard);
  auto *cl = new QVBoxLayout(card);
  cl->setContentsMargins(20, 16, 20, 16);
  cl->setSpacing(12);

  auto *title = new QLabel(tr("Support the Project"));
  title->setStyleSheet(QString("font-size: 17px; font-weight: 800; color: %1; "
                               "background: transparent;").arg(accent));
  cl->addWidget(title);

  auto *desc = new QLabel(
    tr("If you find Entropy-AV useful, consider donating to support "
       "development, server costs, and ongoing maintenance. "
       "Contributions of any size are greatly appreciated."));
  desc->setWordWrap(true);
  desc->setStyleSheet(QString("font-size: 13px; color: %1; line-height: 1.6; "
                              "background: transparent;").arg(textSec));
  cl->addWidget(desc);

  // USDT (TRC-20)
  auto *usdtCard = new QWidget();
  usdtCard->setStyleSheet(QString("background: %1; border-radius: 8px; border: 1px solid %2;")
                              .arg(QColor(bgCard).lighter(108).name(), border));
  auto *usdtL = new QVBoxLayout(usdtCard);
  usdtL->setContentsMargins(16, 12, 16, 12);
  usdtL->setSpacing(6);

  auto *usdtTitle = new QLabel(tr("USDT (TRC-20)"));
  usdtTitle->setStyleSheet(QString("font-size: 14px; font-weight: 700; color: %1; "
                                   "background: transparent;").arg(accent));
  usdtL->addWidget(usdtTitle);

  auto *usdtAddr = new QLabel("TWVsFaRqf6m3f64ZJuYZ1v85E1g5DPphZG");
  usdtAddr->setTextInteractionFlags(Qt::TextSelectableByMouse);
  usdtAddr->setStyleSheet(QString("font-size: 12px; color: %1; font-family: monospace; "
                                  "padding: 8px; background: %2; border-radius: 4px; "
                                  "background: transparent;").arg(text, bg));
  usdtAddr->setWordWrap(true);
  usdtL->addWidget(usdtAddr);

  // Copy button
  auto *copyBtn = new QPushButton(tr("Copy Address"));
  copyBtn->setCursor(Qt::PointingHandCursor);
  copyBtn->setStyleSheet(QString(
    "QPushButton { background: %1; color: #fff; border: none; padding: 8px 16px; "
    "border-radius: 6px; font-weight: 600; font-size: 12px; }"
    "QPushButton:hover { background: %2; }"
  ).arg(accent, QColor(accent).darker(120).name()));
  connect(copyBtn, &QPushButton::clicked, this, []() {
    QApplication::clipboard()->setText("TWVsFaRqf6m3f64ZJuYZ1v85E1g5DPphZG");
  });
  usdtL->addWidget(copyBtn);

  // Trust Wallet link
  auto *twBtn = new QPushButton(tr("Open in Trust Wallet"));
  twBtn->setCursor(Qt::PointingHandCursor);
  twBtn->setStyleSheet(QString(
    "QPushButton { background: transparent; color: %1; border: 1px solid %1; "
    "padding: 8px 16px; border-radius: 6px; font-weight: 600; font-size: 12px; }"
    "QPushButton:hover { background: %2; }"
  ).arg(accent, QColor(accent).lighter(180).name()));
  connect(twBtn, &QPushButton::clicked, this, []() {
    QDesktopServices::openUrl(QUrl(
      "https://link.trustwallet.com/send?coin=195"
      "&address=TWVsFaRqf6m3f64ZJuYZ1v85E1g5DPphZG"
      "&token_id=TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"));
  });
  usdtL->addWidget(twBtn);

  cl->addWidget(usdtCard);

  // Thank you
  auto *thanks = new QLabel(tr("Thank you for your support! 🙏"));
  thanks->setAlignment(Qt::AlignCenter);
  thanks->setStyleSheet(QString("font-size: 13px; font-weight: 600; color: %1; "
                                "padding: 8px; background: transparent;").arg(accent));
  cl->addWidget(thanks);

  lyt->addWidget(card);
  lyt->addStretch();
  return makeScrollPage(scrollContent, bg);
}

// ── Stats ────────────────────────────────────────────────────────────────────

void AboutPage::refreshStats() {
  auto sig = SignatureDatabase::instance().getCounts();
  auto &csm = CloudSignatureManager::instance();
  auto &hl = HeuristicLearner::instance();
  auto &ibl = IntegrityBaseline::instance();

  if (m_statValueLabels.size() < 8) return;

  m_statValueLabels[0]->setText(QLocale().toString(sig.total));
  m_statValueLabels[1]->setText(QLocale().toString(sig.windows));
  m_statValueLabels[2]->setText(QLocale().toString(sig.linuxSig));
  m_statValueLabels[3]->setText(QLocale().toString(sig.macosSig));
  m_statValueLabels[4]->setText(QLocale().toString(csm.feedTotalFetched()));
  m_statValueLabels[5]->setText(QLocale().toString(csm.triangulationCacheCount()));
  m_statValueLabels[6]->setText(QLocale().toString(hl.totalTrained()));
  m_statValueLabels[7]->setText(QLocale().toString(ibl.baselineCount()));
}

void AboutPage::refreshSignatureCounts() {
  refreshStats();
}

// ── Theme ────────────────────────────────────────────────────────────────────

void AboutPage::reloadTheme() {
  auto &tm = ThemeManager::instance();
  const QString accent = tm.color("accent");
  const QString text = tm.color("text_primary");
  const QString textSec = tm.color("text_secondary");
  const QString muted = tm.color("text_muted");
  const QString bg = tm.color("bg_primary");
  const QString bgCard = tm.color("bg_secondary");
  const QString border = tm.color("border");

  if (m_sidebar) {
    m_sidebar->setStyleSheet(QString(
      "QListWidget { background: %1; border: none; border-right: 1px solid %2; "
      "padding: 8px 0; }"
      "QListWidget::item { color: %3; padding: 10px 16px; font-size: 13px; "
      "border: none; }"
      "QListWidget::item:selected { background: %4; color: %5; font-weight: 700; "
      "border-left: 3px solid %5; }"
      "QListWidget::item:hover:!selected { background: %6; }"
    ).arg(bg, border, textSec, QColor(bgCard).lighter(112).name(), accent, bgCard));
  }

  if (m_helpNav) {
    m_helpNav->setStyleSheet(QString(
      "QListWidget { background: %1; border: none; border-right: 1px solid %2; "
      "padding: 8px 0; }"
      "QListWidget::item { color: %3; padding: 8px 14px; font-size: 12px; "
      "border: none; }"
      "QListWidget::item:selected { background: %4; color: %5; font-weight: 700; "
      "border-left: 3px solid %5; }"
      "QListWidget::item:hover:!selected { background: %6; }"
    ).arg(bg, border, textSec, QColor(bgCard).lighter(112).name(), accent, bgCard));
  }

  if (m_helpView) {
    m_helpView->setStyleSheet(QString(
      "QTextBrowser { background: %1; color: %2; border: none; "
      "padding: 16px 20px; font-size: 13px; line-height: 1.6; }"
    ).arg(bg, textSec));
  }

  refreshStats();
}
