// SPDX-License-Identifier: GPL-3.0-or-later

#include "ToolsPage.hpp"
#include "CloudScanner.hpp"
#include "CloudSignatureManager.hpp"
#include "DetailDialog.hpp"
#include "StyledDialog.hpp"
#include "ThemeManager.hpp"
#include "SettingsManager.hpp"
#include "ui_ToolsPage.h"

#include <QApplication>
#include <QDesktopServices>
#include <QDir>
#include <QDirIterator>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QSvgRenderer>
#include <QTableWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrlQuery>
#include <QPushButton>
#include <QFrame>
#include <QDateTime>

static QPixmap loadSvg(const QString &path, int size) {
  QSvgRenderer r(path);
  QPixmap pm(size, size);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  r.render(&p);
  p.end();
  return pm;
}

static bool isExtInstalled(const QString &browser) {
  QString home = QDir::homePath();
  QString f = "com.entropyav.scanner.json";

  QStringList paths;
  if (browser == "chrome") {
    paths << home + "/.config/google-chrome/NativeMessagingHosts/" + f;
    paths << home + "/.config/chromium/NativeMessagingHosts/" + f;
    paths << "/etc/opt/chrome/native-messaging-hosts/" + f;
  } else if (browser == "firefox") {
    paths << home + "/.mozilla/native-messaging-hosts/" + f;
    paths << "/usr/lib/mozilla/native-messaging-hosts/" + f;
  } else if (browser == "thunderbird") {
    paths << home + "/.thunderbird/native-messaging-hosts/" + f;
    paths << "/usr/lib/thunderbird/native-messaging-hosts/" + f;
  }
  for (auto &p : paths)
    if (QFile::exists(p)) return true;
  return false;
}

ToolsPage::ToolsPage(QWidget *parent) : QWidget(parent), ui(new Ui::ToolsPage) {
  ui->setupUi(this);
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };

  // ── Tool buttons ──
  m_toolBtns.append(createTool(tr("Quarantine"), ":/icons/quarantine.svg",
                               [this]() { emit quarantineClicked(); }));
  ui->toolsGrid->addWidget(m_toolBtns.last(), 0, 0);
  m_toolBtns.append(
      createTool(tr("Whitelist"), ":/icons/shield_check.svg", [this]() { emit whitelistClicked(); }));
  ui->toolsGrid->addWidget(m_toolBtns.last(), 0, 1);
  m_toolBtns.append(createTool(tr("Repair Drive"), ":/icons/tools.svg",
                               [this]() { emit repairDriveClicked(); }));
  ui->toolsGrid->addWidget(m_toolBtns.last(), 0, 2);

  // ── Browser extensions ──
  struct ExtDef { QString key, iconPath, name; };
  QVector<ExtDef> exts = {
    {"chrome",     ":/icons/chrome.svg",     tr("Chrome / Chromium")},
    {"firefox",    ":/icons/firefox.svg",    tr("Firefox")},
    {"thunderbird",":/icons/thunderbird.svg", tr("Thunderbird")},
  };
  for (int i = 0; i < exts.size(); ++i) {
    auto &e = exts[i];
    bool inst = isExtInstalled(e.key);

    QPushButton *card = new QPushButton();
    card->setFixedSize(160, 130);
    card->setCursor(Qt::PointingHandCursor);
    card->setStyleSheet(
        QString("QPushButton { background: transparent; border: none; "
                "border-radius: 12px; }"
                "QPushButton:hover { background-color: %1; }")
            .arg(C("sidebar_hover")));

    QVBoxLayout *cl = new QVBoxLayout(card);
    cl->setContentsMargins(8, 12, 8, 8);
    cl->setSpacing(4);
    cl->setAlignment(Qt::AlignCenter);

    QLabel *ico = new QLabel();
    ico->setPixmap(loadSvg(e.iconPath, 36));
    ico->setAlignment(Qt::AlignCenter);
    ico->setStyleSheet("background: transparent;");
    cl->addWidget(ico);

    QLabel *nm = new QLabel(e.name);
    nm->setAlignment(Qt::AlignCenter);
    nm->setWordWrap(true);
    nm->setStyleSheet(
        QString("font-size: 12px; font-weight: 700; color: %1; "
                "background: transparent;").arg(C("sidebar_text")));
    cl->addWidget(nm);

    QLabel *st = new QLabel(inst ? tr("Installed") : tr("Not installed"));
    st->setAlignment(Qt::AlignCenter);
    st->setStyleSheet(
        QString("font-size: 10px; font-weight: 600; color: %1; "
                "background: %2; border-radius: 4px; padding: 2px 8px;")
            .arg(inst ? C("success") : C("text_muted"),
                 inst ? "rgba(34,197,94,0.15)" : "transparent"));
    st->setObjectName("extStatus_" + e.key);
    cl->addWidget(st, 0, Qt::AlignCenter);

    card->setLayout(cl);
    connect(card, &QPushButton::clicked, this, [this, e]() {
      showInstallGuide(e.key);
    });

    ui->toolsGrid->addWidget(card, 1, i);
    m_extPanels.append(card);
    m_extNames.append(e.name);
  }

  // ── Cloud Batch Scan section ──
  {
    QFrame *sep = new QFrame();
    sep->setFrameShape(QFrame::HLine);
    sep->setStyleSheet(QString("background: %1; max-height: 1px;").arg(C("border")));
    ui->scrollLayout->addWidget(sep);

    QLabel *cbTitle = new QLabel(tr("CLOUD BATCH SCAN"));
    cbTitle->setStyleSheet(
        QString("font-size: 12px; font-weight: 700; letter-spacing: 2px; "
                "color: %1; padding: 12px 0 4px 0;")
            .arg(C("text_muted")));
    ui->scrollLayout->addWidget(cbTitle);

    QLabel *cbDesc = new QLabel(
        tr("Submit files to VirusTotal, MalwareBazaar & CIRCL Hashlookup. "
           "Results cached for 24h. VT rate-limited to 4 req/min (free tier)."));
    cbDesc->setWordWrap(true);
    cbDesc->setStyleSheet(
        QString("font-size: 11px; color: %1; padding-bottom: 8px;")
            .arg(C("text_muted")));
    ui->scrollLayout->addWidget(cbDesc);

    // Toolbar
    QHBoxLayout *cbToolbar = new QHBoxLayout();
    cbToolbar->setSpacing(8);

    auto makeBtn = [&](const QString &text, const QString &objName) -> QPushButton * {
      QPushButton *b = new QPushButton(text);
      b->setObjectName(objName);
      b->setFixedHeight(32);
      cbToolbar->addWidget(b);
      return b;
    };

    QPushButton *addFilesBtn = makeBtn(tr("Add Files"), "accentBtn");
    QPushButton *addFolderBtn = makeBtn(tr("Add Folder"), "accentBtn");
    QPushButton *startBtn = makeBtn(tr("Start Analysis"), "accentBtn");
    QPushButton *clearBtn = makeBtn(tr("Clear"), "dangerBtn");
    cbToolbar->addStretch();
    ui->scrollLayout->addLayout(cbToolbar);

    // Table
    m_cloudTable = new QTableWidget(0, 5);
    m_cloudTable->setHorizontalHeaderLabels(
        {tr("File"), tr("SHA256"), tr("Status"), tr("Source"), tr("Threat Name")});
    m_cloudTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_cloudTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_cloudTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_cloudTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_cloudTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_cloudTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_cloudTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_cloudTable->setAlternatingRowColors(true);
    m_cloudTable->setMinimumHeight(160);
    ui->scrollLayout->addWidget(m_cloudTable);

    // Stats
    m_cloudStats = new QLabel(tr("No files added."));
    m_cloudStats->setStyleSheet(
        QString("font-size: 12px; color: %1; padding: 4px 0;")
            .arg(C("text_muted")));
    ui->scrollLayout->addWidget(m_cloudStats);

    // Connections
    connect(addFilesBtn, &QPushButton::clicked, this, [this]() {
      QStringList files = QFileDialog::getOpenFileNames(
          this, tr("Select files for cloud analysis"));
      for (const QString &f : files)
        addCloudRow(f);
    });
    connect(addFolderBtn, &QPushButton::clicked, this, [this]() {
      QString dir = QFileDialog::getExistingDirectory(
          this, tr("Select folder for cloud analysis"));
      if (dir.isEmpty()) return;
      QDirIterator it(dir, QDir::Files | QDir::NoDotAndDotDot,
                      QDirIterator::Subdirectories);
      while (it.hasNext())
        addCloudRow(it.next());
    });
    connect(startBtn, &QPushButton::clicked, this, [this]() {
      m_cloudChecking = m_cloudClean = m_cloudDetected = 0;
      for (int i = 0; i < m_cloudTable->rowCount(); ++i) {
        QString path = m_cloudTable->item(i, 0)->text();
        QString st = m_cloudTable->item(i, 2)->text();
        if (st == tr("Checking") || st == tr("Clean") || st == tr("Detected"))
          continue;
        updateCloudRow(i, tr("Checking"), {}, {});
        m_cloudChecking++;
        CloudScanner::instance().enqueueFile(path);
      }
      m_cloudPending = 0;
      updateCloudStats();
    });
    connect(clearBtn, &QPushButton::clicked, this, [this]() {
      CloudScanner::instance().clearPending();
      m_cloudTable->setRowCount(0);
      m_cloudPending = m_cloudChecking = m_cloudClean = m_cloudDetected = 0;
      updateCloudStats();
    });
    connect(&CloudScanner::instance(), &CloudScanner::fileResult, this,
            [this](const QString &fp, bool detected,
                   const QString &threat, const QString &source) {
      for (int i = 0; i < m_cloudTable->rowCount(); ++i) {
        if (m_cloudTable->item(i, 0)->text() == fp) {
          if (detected) {
            updateCloudRow(i, tr("Detected"), threat, source);
            m_cloudDetected++;
          } else {
            updateCloudRow(i, tr("Clean"), {}, {});
            m_cloudClean++;
          }
          m_cloudChecking--;
          updateCloudStats();
          break;
        }
      }
    });
  }

  // ── Threat Intelligence section ──
  {
    QFrame *sep = new QFrame();
    sep->setFrameShape(QFrame::HLine);
    sep->setStyleSheet(QString("background: %1; max-height: 1px;").arg(C("border")));
    ui->scrollLayout->addWidget(sep);

    QLabel *tiTitle = new QLabel(tr("THREAT INTELLIGENCE"));
    tiTitle->setStyleSheet(
        QString("font-size: 12px; font-weight: 700; letter-spacing: 2px; "
                "color: %1; padding: 12px 0 4px 0;")
            .arg(C("text_muted")));
    ui->scrollLayout->addWidget(tiTitle);

    m_threatTab = new QTabWidget();
    m_threatTab->setStyleSheet(QString(
        "QTabWidget::pane { background: %1; border-radius: 8px; border: none; padding: 8px; }"
        "QTabBar::tab { background: transparent; color: %2; padding: 8px 20px; "
        "font-weight: 600; font-size: 12px; border: none; }"
        "QTabBar::tab:selected { color: %3; border-bottom: 2px solid %3; }"
    ).arg(C("bg_secondary"), C("text_muted"), C("accent")));
    m_threatTab->addTab(createMbTab(), tr("MalwareBazaar"));
    m_threatTab->addTab(createVtTab(), tr("VirusTotal"));
    m_threatTab->addTab(createCirclTab(), tr("CIRCL Hashlookup"));
    m_threatTab->addTab(createCloudHistoryTab(), tr("History"));
    ui->scrollLayout->addWidget(m_threatTab);
  }
}

ToolsPage::~ToolsPage() { delete ui; }

QPushButton *ToolsPage::createTool(QString name, QString iconPath,
                                   const std::function<void()> &func) {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
  QPushButton *b = new QPushButton(name);
  b->setIcon(QIcon(loadSvg(iconPath, 32)));
  b->setIconSize(QSize(32, 32));
  b->setFixedSize(160, 120);
  b->setCursor(Qt::PointingHandCursor);
  b->setStyleSheet(
      QString("QPushButton { background: transparent; color: %1; border: none; "
              "border-radius: 12px; font-size: 13px; font-weight: 600; "
              "padding: 16px 8px; }"
              "QPushButton:hover { background-color: %2; color: %3; }")
          .arg(C("sidebar_text"), C("sidebar_hover"), C("sidebar_text_sel")));
  connect(b, &QPushButton::clicked, func);
  return b;
}

void ToolsPage::showBrowserInstructions(const QString &browser) {
  QString title, steps;

  if (browser == "chrome") {
    title = tr("Chrome / Chromium — Extension Setup");
    steps = tr(
        "1. Open Chrome and go to chrome://extensions\n"
        "2. Enable Developer mode (top right toggle)\n"
        "3. Click «Load unpacked»\n"
        "4. Select the folder: extensions/chrome\n"
        "5. The extension should appear in the toolbar\n\n"
        "The native messenger host must be registered system-wide;\n"
        "run setup-extensions.sh if you haven't already.");
  } else if (browser == "firefox") {
    title = tr("Firefox — Extension Setup");
    steps = tr(
        "1. Open Firefox and go to about:debugging\n"
        "2. Click «This Firefox»\n"
        "3. Click «Load Temporary Add-on…»\n"
        "4. Select the file: extensions/firefox/manifest.json\n\n"
        "For permanent installation, package as .xpi and\n"
        "sign with Mozilla Add-ons.");
  } else if (browser == "thunderbird") {
    title = tr("Thunderbird — Extension Setup");
    steps = tr(
        "1. Open Thunderbird and go to about:debugging\n"
        "2. Click «This Thunderbird»\n"
        "3. Click «Load Temporary Add-on…»\n"
        "4. Select the file: extensions/thunderbird/manifest.json\n\n"
        "For permanent installation, package as .xpi.");
  }

  QMessageBox msg(this);
  msg.setWindowTitle(title);
  msg.setText(steps);
  msg.setIcon(QMessageBox::Information);
  StyledDialog::applyTheme(msg);
  QString extPage = browser == "chrome" ? "chrome://extensions" : "about:addons";
  auto *cfgBtn = msg.addButton(tr("Configure in Browser"), QMessageBox::ActionRole);
  connect(cfgBtn, &QPushButton::clicked, this, [extPage]() {
    QDesktopServices::openUrl(QUrl(extPage));
  });
  msg.addButton(QMessageBox::Close);
  msg.exec();
}

void ToolsPage::showInstallGuide(const QString &browser) {
  QString extId = "entropy-av@example.com";
  QString title, details;

  if (browser == "chrome") {
    title = tr("Chrome / Chromium — Manual Installation");
    details = tr(
        "1. Install the native messenger host:\n"
        "   sudo cp build/com.entropyav.scanner.json "
        "/etc/opt/chrome/native-messaging-hosts/\n"
        "   sudo cp build/entropy-av/native-messaging-host.py "
        "/usr/local/bin/\n\n"
        "2. Install the extension from the Chrome Web Store\n"
        "   or load unpacked from extensions/chrome/\n\n"
        "3. Verify extension ID: %1\n\n"
        "4. The native host path must match in both\n"
        "   manifest.json and the NMH JSON file.")
        .arg(extId);
  } else if (browser == "firefox") {
    title = tr("Firefox — Manual Installation");
    details = tr(
        "1. Install the native messenger host:\n"
        "   sudo cp build/com.entropyav.scanner.json "
        "/usr/lib/mozilla/native-messaging-hosts/\n"
        "   sudo cp build/entropy-av/native-messaging-host.py "
        "/usr/local/bin/\n\n"
        "2. Install the extension from Firefox Add-ons\n"
        "   or load unpacked from extensions/firefox/\n\n"
        "3. Extension ID is set in manifest.json\n"
        "   (browser_specific_settings.gecko.id)\n\n"
        "4. Restart Firefox after installation.");
  } else if (browser == "thunderbird") {
    title = tr("Thunderbird — Manual Installation");
    details = tr(
        "1. Install the native messenger host:\n"
        "   sudo cp build/com.entropyav.scanner.json "
        "/usr/lib/thunderbird/native-messaging-hosts/\n"
        "   sudo cp build/entropy-av/native-messaging-host.py "
        "/usr/local/bin/\n\n"
        "2. Install the extension from Thunderbird Add-ons\n"
        "   or load temporarily from extensions/thunderbird/\n\n"
        "3. Extension ID is set in manifest.json\n"
        "   (browser_specific_settings.gecko.id)\n\n"
        "4. Restart Thunderbird after installation.");
  }

  QMessageBox msg(this);
  msg.setWindowTitle(title);
  msg.setText(details);
  msg.setIcon(QMessageBox::Information);
  StyledDialog::applyTheme(msg);
  QString extPage = browser == "chrome" ? "chrome://extensions" : "about:addons";
  auto *cfgBtn = msg.addButton(tr("Configure in Browser"), QMessageBox::ActionRole);
  connect(cfgBtn, &QPushButton::clicked, this, [extPage]() {
    QDesktopServices::openUrl(QUrl(extPage));
  });
  msg.addButton(QMessageBox::Close);
  msg.exec();
}

void ToolsPage::reloadTheme() {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
  for (auto *btn : m_toolBtns) {
    btn->setStyleSheet(
        QString("QPushButton { background: transparent; color: %1; border: none; "
                "border-radius: 12px; font-size: 13px; font-weight: 600; "
                "padding: 16px 8px; }"
                "QPushButton:hover { background-color: %2; color: %3; }")
            .arg(C("sidebar_text"), C("sidebar_hover"), C("sidebar_text_sel")));
  }
  for (auto *card : m_extPanels) {
    card->setStyleSheet(
        QString("QPushButton { background: transparent; border: none; "
                "border-radius: 12px; }"
                "QPushButton:hover { background-color: %1; }")
            .arg(C("sidebar_hover")));
  }
  if (m_threatTab) {
    m_threatTab->setStyleSheet(QString(
        "QTabWidget::pane { background: %1; border-radius: 8px; border: none; padding: 8px; }"
        "QTabBar::tab { background: transparent; color: %2; padding: 8px 20px; "
        "font-weight: 600; font-size: 12px; border: none; }"
        "QTabBar::tab:selected { color: %3; border-bottom: 2px solid %3; }"
    ).arg(C("bg_secondary"), C("text_muted"), C("accent")));
  }
  if (m_cloudStats) {
    m_cloudStats->setStyleSheet(
        QString("font-size: 12px; color: %1; padding: 4px 0;")
            .arg(C("text_muted")));
  }
}

// ── Cloud batch helpers ──

void ToolsPage::addCloudRow(const QString &filePath) {
  for (int i = 0; i < m_cloudTable->rowCount(); ++i)
    if (m_cloudTable->item(i, 0)->text() == filePath)
      return;

  int row = m_cloudTable->rowCount();
  m_cloudTable->insertRow(row);
  QTableWidgetItem *pathItem = new QTableWidgetItem(filePath);
  pathItem->setToolTip(filePath);
  m_cloudTable->setItem(row, 0, pathItem);
  m_cloudTable->setItem(row, 1, new QTableWidgetItem(tr("Pending")));
  m_cloudTable->setItem(row, 2, new QTableWidgetItem(tr("Queued")));
  m_cloudTable->setItem(row, 3, new QTableWidgetItem({}));
  m_cloudTable->setItem(row, 4, new QTableWidgetItem({}));
  m_cloudPending++;
  updateCloudStats();
}

void ToolsPage::updateCloudRow(int row, const QString &status,
                               const QString &threat, const QString &source) {
  if (row < 0 || row >= m_cloudTable->rowCount())
    return;

  auto set = [&](int col, const QString &text) {
    if (m_cloudTable->item(row, col))
      m_cloudTable->item(row, col)->setText(text);
  };
  set(2, status);
  set(3, source);
  set(4, threat);

  auto &tm = ThemeManager::instance();
  QString fg = tm.color("text_primary");
  if (status == tr("Detected"))
    fg = tm.color("danger");
  else if (status == tr("Clean"))
    fg = tm.color("success");
  else if (status == tr("Checking"))
    fg = tm.color("warning");

  for (int c = 0; c < m_cloudTable->columnCount(); ++c) {
    if (auto *item = m_cloudTable->item(row, c))
      item->setForeground(QColor(fg));
  }
}

void ToolsPage::updateCloudStats() {
  if (!m_cloudTable || !m_cloudTable->rowCount()) {
    m_cloudStats->setText(tr("No files added."));
    return;
  }
  m_cloudStats->setText(
      tr("Pending: %1 | Checking: %2 | Clean: %3 | Detected: %4")
          .arg(m_cloudPending).arg(m_cloudChecking)
          .arg(m_cloudClean).arg(m_cloudDetected));
}

// ── MalwareBazaar tab ──

QWidget *ToolsPage::createMbTab() {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
  QWidget *w = new QWidget();
  QVBoxLayout *l = new QVBoxLayout(w);
  l->setContentsMargins(12, 12, 12, 12);
  l->setSpacing(10);

  QLabel *desc = new QLabel(tr("Search malware samples by hash (MD5, SHA1, SHA256) from abuse.ch MalwareBazaar."));
  desc->setWordWrap(true);
  desc->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent;").arg(C("text_secondary")));
  l->addWidget(desc);

  QHBoxLayout *hl = new QHBoxLayout();
  m_mbHashInput = new QLineEdit();
  m_mbHashInput->setPlaceholderText(tr("Enter hash (MD5/SHA1/SHA256)..."));
  m_mbHashInput->setStyleSheet(
      QString("background: %1; color: %2; border: 1px solid %3; border-radius: 6px; padding: 8px 12px; font-size: 13px;")
          .arg(C("bg_primary"), C("text_primary"), C("border")));
  hl->addWidget(m_mbHashInput, 1);

  QPushButton *lookupBtn = new QPushButton(tr("Lookup"));
  lookupBtn->setObjectName("successBtn");
  lookupBtn->setFixedSize(100, 36);
  connect(lookupBtn, &QPushButton::clicked, this, [this]() {
    QString hash = m_mbHashInput->text().trimmed();
    if (!hash.isEmpty()) lookupMalwareBazaar(hash);
  });
  connect(m_mbHashInput, &QLineEdit::returnPressed, lookupBtn, &QPushButton::click);
  hl->addWidget(lookupBtn);
  l->addLayout(hl);

  m_mbResult = new QTextEdit();
  m_mbResult->setReadOnly(true);
  m_mbResult->setStyleSheet(
      QString("QTextEdit { background: %1; color: %2; border: none; border-radius: 6px; padding: 8px; font-size: 12px; font-family: monospace; }")
          .arg(C("bg_primary"), C("text_primary")));
  m_mbResult->setMinimumHeight(160);
  l->addWidget(m_mbResult, 1);

  return w;
}

// ── VirusTotal tab ──

QWidget *ToolsPage::createVtTab() {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
  QWidget *w = new QWidget();
  QVBoxLayout *l = new QVBoxLayout(w);
  l->setContentsMargins(12, 12, 12, 12);
  l->setSpacing(10);

  QLabel *desc = new QLabel(tr("Lookup file hashes on VirusTotal. Requires a free API key."));
  desc->setWordWrap(true);
  desc->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent;").arg(C("text_secondary")));
  l->addWidget(desc);

  QHBoxLayout *keyL = new QHBoxLayout();
  QLabel *keyLabel = new QLabel(tr("API Key:"));
  keyLabel->setStyleSheet(QString("font-size: 12px; font-weight: 600; color: %1; background: transparent;").arg(C("text_primary")));
  keyL->addWidget(keyLabel);
  m_vtApiKeyInput = new QLineEdit();
  m_vtApiKeyInput->setPlaceholderText(tr("Enter VirusTotal API key..."));
  m_vtApiKeyInput->setEchoMode(QLineEdit::Password);
  m_vtApiKeyInput->setStyleSheet(
      QString("background: %1; color: %2; border: 1px solid %3; border-radius: 6px; padding: 8px 12px; font-size: 13px;")
          .arg(C("bg_primary"), C("text_primary"), C("border")));
  m_vtApiKeyInput->setText(SettingsManager::instance().getCloudApiKey());
  keyL->addWidget(m_vtApiKeyInput, 1);

  QPushButton *saveKeyBtn = new QPushButton(tr("Save"));
  saveKeyBtn->setFixedSize(80, 36);
  saveKeyBtn->setStyleSheet(
      QString("QPushButton { background: %1; color: #fff; border: none; border-radius: 6px; padding: 6px 16px; font-weight: 600; }"
              "QPushButton:hover { background: %2; }")
          .arg(C("accent"), C("accent_hover")));
  connect(saveKeyBtn, &QPushButton::clicked, this, [this]() {
    SettingsManager::instance().setCloudApiKey(m_vtApiKeyInput->text());
  });
  keyL->addWidget(saveKeyBtn);
  l->addLayout(keyL);

  QHBoxLayout *hl = new QHBoxLayout();
  m_vtHashInput = new QLineEdit();
  m_vtHashInput->setPlaceholderText(tr("Enter hash (MD5/SHA1/SHA256)..."));
  m_vtHashInput->setStyleSheet(
      QString("background: %1; color: %2; border: 1px solid %3; border-radius: 6px; padding: 8px 12px; font-size: 13px;")
          .arg(C("bg_primary"), C("text_primary"), C("border")));
  hl->addWidget(m_vtHashInput, 1);

  QPushButton *lookupBtn = new QPushButton(tr("Lookup"));
  lookupBtn->setObjectName("successBtn");
  lookupBtn->setFixedSize(100, 36);
  connect(lookupBtn, &QPushButton::clicked, this, [this]() {
    QString hash = m_vtHashInput->text().trimmed();
    if (!hash.isEmpty()) lookupVirusTotal(hash);
  });
  connect(m_vtHashInput, &QLineEdit::returnPressed, lookupBtn, &QPushButton::click);
  hl->addWidget(lookupBtn);
  l->addLayout(hl);

  m_vtResult = new QTextEdit();
  m_vtResult->setReadOnly(true);
  m_vtResult->setStyleSheet(
      QString("QTextEdit { background: %1; color: %2; border: none; border-radius: 6px; padding: 8px; font-size: 12px; font-family: monospace; }")
          .arg(C("bg_primary"), C("text_primary")));
  m_vtResult->setMinimumHeight(160);
  l->addWidget(m_vtResult, 1);

  return w;
}

// ── CIRCL Hashlookup tab ──

QWidget *ToolsPage::createCirclTab() {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
  QWidget *w = new QWidget();
  QVBoxLayout *l = new QVBoxLayout(w);
  l->setContentsMargins(12, 12, 12, 12);
  l->setSpacing(10);

  QLabel *desc = new QLabel(
      tr("Search SHA256 hashes on CIRCL Hashlookup — a public service by "
         "the Computer Incident Response Center Luxembourg."));
  desc->setWordWrap(true);
  desc->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent;").arg(C("text_secondary")));
  l->addWidget(desc);

  QHBoxLayout *hl = new QHBoxLayout();
  m_circlHashInput = new QLineEdit();
  m_circlHashInput->setPlaceholderText(tr("Enter SHA256 hash..."));
  m_circlHashInput->setStyleSheet(
      QString("background: %1; color: %2; border: 1px solid %3; border-radius: 6px; padding: 8px 12px; font-size: 13px;")
          .arg(C("bg_primary"), C("text_primary"), C("border")));
  hl->addWidget(m_circlHashInput, 1);

  QPushButton *lookupBtn = new QPushButton(tr("Lookup"));
  lookupBtn->setObjectName("successBtn");
  lookupBtn->setFixedSize(100, 36);
  connect(lookupBtn, &QPushButton::clicked, this, [this]() {
    QString hash = m_circlHashInput->text().trimmed();
    if (!hash.isEmpty()) lookupCircl(hash);
  });
  connect(m_circlHashInput, &QLineEdit::returnPressed, lookupBtn, &QPushButton::click);
  hl->addWidget(lookupBtn);
  l->addLayout(hl);

  m_circlResult = new QTextEdit();
  m_circlResult->setReadOnly(true);
  m_circlResult->setStyleSheet(
      QString("QTextEdit { background: %1; color: %2; border: none; border-radius: 6px; padding: 8px; font-size: 12px; font-family: monospace; }")
          .arg(C("bg_primary"), C("text_primary")));
  m_circlResult->setMinimumHeight(160);
  l->addWidget(m_circlResult, 1);

  return w;
}

QWidget *ToolsPage::createCloudHistoryTab() {
  auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
  QWidget *w = new QWidget();
  QVBoxLayout *l = new QVBoxLayout(w);
  l->setContentsMargins(12, 12, 12, 12);
  l->setSpacing(10);

  QLabel *desc = new QLabel(
      tr("Hashes that have been checked against VirusTotal, MalwareBazaar, "
         "and CIRCL during triangulation. Results are cached locally."));
  desc->setWordWrap(true);
  desc->setStyleSheet(QString("font-size: 12px; color: %1; background: transparent;").arg(C("text_secondary")));
  l->addWidget(desc);

  QHBoxLayout *hl = new QHBoxLayout();
  QPushButton *refreshBtn = new QPushButton(tr("Refresh"));
  refreshBtn->setObjectName("successBtn");
  refreshBtn->setFixedSize(100, 36);
  connect(refreshBtn, &QPushButton::clicked, this, &ToolsPage::refreshCloudHistory);
  hl->addWidget(refreshBtn);
  hl->addStretch();
  l->addLayout(hl);

  m_cloudHistoryTable = new QTableWidget(0, 5);
  m_cloudHistoryTable->setHorizontalHeaderLabels(
      {tr("Hash"), tr("Threat Name"), tr("Sources"), tr("Count"), tr("Timestamp")});
  m_cloudHistoryTable->horizontalHeader()->setStretchLastSection(false);
  m_cloudHistoryTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
  m_cloudHistoryTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
  m_cloudHistoryTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
  m_cloudHistoryTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
  m_cloudHistoryTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
  m_cloudHistoryTable->setSelectionBehavior(QAbstractItemView::SelectRows);
  m_cloudHistoryTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
  m_cloudHistoryTable->setAlternatingRowColors(true);
  m_cloudHistoryTable->setStyleSheet(
      QString("QTableWidget { background: %1; color: %2; border: none; border-radius: 6px; "
              "gridline-color: %3; }"
              "QHeaderView::section { background: %4; color: %2; font-weight: bold; "
              "padding: 6px; border: none; }")
          .arg(C("bg_secondary"), C("text_primary"), C("border"), C("bg_primary")));
  l->addWidget(m_cloudHistoryTable, 1);

  connect(m_cloudHistoryTable, &QTableWidget::cellDoubleClicked,
          this, [this](int row, int) {
    if (row < 0) return;
    auto *hashItem = m_cloudHistoryTable->item(row, 0);
    auto *nameItem = m_cloudHistoryTable->item(row, 1);
    auto *srcItem = m_cloudHistoryTable->item(row, 2);
    auto *cntItem = m_cloudHistoryTable->item(row, 3);
    auto *tsItem = m_cloudHistoryTable->item(row, 4);
    if (!hashItem) return;
    QVector<QPair<QString, QString>> fields = {
        {tr("Hash"), hashItem->text()},
        {tr("Threat Name"), nameItem ? nameItem->text() : QString()},
        {tr("Sources"), srcItem ? srcItem->text() : QString()},
        {tr("Confidence"), cntItem ? cntItem->text() : QString()},
        {tr("Timestamp"), tsItem ? tsItem->text() : QString()}};
    DetailDialog dlg(tr("Cloud History Details"), fields, this);
    dlg.exec();
  });

  refreshCloudHistory();
  return w;
}

void ToolsPage::refreshCloudHistory() {
  if (!m_cloudHistoryTable) return;
  auto records = CloudSignatureManager::instance().getTriangulationHistory(200);
  m_cloudHistoryTable->setRowCount(records.size());
  for (int i = 0; i < records.size(); ++i) {
    auto &r = records[i];
    m_cloudHistoryTable->setItem(i, 0, new QTableWidgetItem(r.hash));
    m_cloudHistoryTable->setItem(i, 1, new QTableWidgetItem(
        r.threatName.isEmpty() ? tr("Clean") : r.threatName));
    m_cloudHistoryTable->setItem(i, 2, new QTableWidgetItem(
        r.sources.isEmpty() ? QStringLiteral("—") : r.sources.join(", ")));
    m_cloudHistoryTable->setItem(i, 3, new QTableWidgetItem(
        QString::number(r.sourceCount) + "/3"));
    m_cloudHistoryTable->setItem(i, 4, new QTableWidgetItem(
        r.timestamp.isValid() ? r.timestamp.toString("yyyy-MM-dd HH:mm:ss")
                              : QStringLiteral("—")));

    if (!r.threatName.isEmpty()) {
      m_cloudHistoryTable->item(i, 1)->setForeground(QColor("#e74c3c"));
    }
  }
  m_cloudHistoryTable->resizeRowsToContents();
}

// ── API lookups ──

void ToolsPage::lookupMalwareBazaar(const QString &hash) {
  m_mbResult->setText(tr("Looking up %1...").arg(hash));

  QNetworkRequest req(QUrl("https://bazaar.abuse.ch/api/"));
  req.setHeader(QNetworkRequest::ContentTypeHeader, "application/x-www-form-urlencoded");

  QUrlQuery query;
  query.addQueryItem("query", "get_info");
  query.addQueryItem("hash", hash);

  QNetworkReply *reply = m_net.post(req, query.toString(QUrl::FullyEncoded).toUtf8());
  connect(reply, &QNetworkReply::finished, this, [this, reply]() {
    reply->deleteLater();
    if (reply->error() != QNetworkReply::NoError) {
      m_mbResult->setText(tr("Error: %1").arg(reply->errorString()));
      return;
    }
    showMbResult(reply->readAll());
  });
}

void ToolsPage::lookupVirusTotal(const QString &hash) {
  QString apiKey = m_vtApiKeyInput->text().trimmed();
  if (apiKey.isEmpty()) {
    m_vtResult->setText(tr("Please enter a VirusTotal API key first."));
    return;
  }

  m_vtResult->setText(tr("Looking up %1...").arg(hash));

  QNetworkRequest req(QUrl(QString("https://www.virustotal.com/api/v3/files/%1").arg(hash)));
  req.setRawHeader("x-apikey", apiKey.toUtf8());

  QNetworkReply *reply = m_net.get(req);
  connect(reply, &QNetworkReply::finished, this, [this, reply]() {
    reply->deleteLater();
    if (reply->error() != QNetworkReply::NoError) {
      m_vtResult->setText(tr("Error: %1").arg(reply->errorString()));
      return;
    }
    showVtResult(reply->readAll());
  });
}

void ToolsPage::lookupCircl(const QString &hash) {
  m_circlResult->setText(tr("Looking up %1...").arg(hash));

  QNetworkRequest req(QUrl(QString("https://hashlookup.circl.lu/lookup/sha256/%1").arg(hash)));
  req.setTransferTimeout(15000);

  QNetworkReply *reply = m_net.get(req);
  connect(reply, &QNetworkReply::finished, this, [this, reply]() {
    reply->deleteLater();
    if (reply->error() != QNetworkReply::NoError) {
      m_circlResult->setText(tr("Error: %1").arg(reply->errorString()));
      return;
    }
    showCirclResult(reply->readAll());
  });
}

void ToolsPage::showMbResult(const QByteArray &data) {
  QJsonDocument doc = QJsonDocument::fromJson(data);
  QJsonObject obj = doc.object();
  int responseCode = obj["response_code"].toInt();

  if (responseCode != 200) {
    QString qd = obj["query_status"].toString();
    m_mbResult->setText(qd.isEmpty() ? tr("No results found.") : qd);
    return;
  }

  QJsonArray dataArr = obj["data"].toArray();
  if (dataArr.isEmpty()) {
    m_mbResult->setText(tr("No data returned."));
    return;
  }

  QJsonObject first = dataArr[0].toObject();
  QString sha256 = first["sha256_hash"].toString();
  QString md5 = first["md5_hash"].toString();
  QString fileName = first["file_name"].toString();
  QString fileType = first["file_type"].toString();
  QString fileSize = QString::number(first["file_size"].toDouble() / 1024.0, 'f', 1) + " KB";
  QString firstSeen = first["first_seen"].toString();
  QString signature = first["signature"].toString();
  QJsonArray tags = first["tags"].toArray();

  QString tagStr;
  for (const auto &t : tags)
    tagStr += t.toString() + ", ";
  if (tagStr.endsWith(", ")) tagStr.chop(2);

  QString result;
  result += tr("SHA256: %1\n").arg(sha256);
  if (!md5.isEmpty()) result += tr("MD5: %1\n").arg(md5);
  result += tr("File Name: %1\n").arg(fileName.isEmpty() ? tr("(unknown)") : fileName);
  result += tr("File Type: %1\n").arg(fileType.isEmpty() ? tr("(unknown)") : fileType);
  result += tr("File Size: %1\n").arg(fileSize);
  result += tr("First Seen: %1\n").arg(firstSeen.isEmpty() ? tr("(unknown)") : firstSeen);
  result += tr("Signature: %1\n").arg(signature.isEmpty() ? tr("(none)") : signature);
  if (!tagStr.isEmpty())
    result += tr("Tags: %1\n").arg(tagStr);

  m_mbResult->setText(result);
}

void ToolsPage::showVtResult(const QByteArray &data) {
  QJsonDocument doc = QJsonDocument::fromJson(data);
  QJsonObject obj = doc.object();
  QJsonObject errorObj = obj["error"].toObject();

  if (!errorObj.isEmpty()) {
    m_vtResult->setText(tr("API Error: %1").arg(errorObj["message"].toString()));
    return;
  }

  QJsonObject attrs = obj["data"].toObject()["attributes"].toObject();
  QJsonObject lastStats = attrs["last_analysis_stats"].toObject();

  int malicious = lastStats["malicious"].toInt();
  int suspicious = lastStats["suspicious"].toInt();
  int undetected = lastStats["undetected"].toInt();
  int harmless = lastStats["harmless"].toInt();

  QString result;
  result += tr("File: %1\n").arg(attrs["meaningful_name"].toString());
  result += tr("SHA256: %1\n").arg(attrs["sha256"].toString());
  result += tr("File Type: %1\n").arg(attrs["type_description"].toString());
  result += tr("Size: %1 KB\n").arg(QString::number(attrs["size"].toDouble() / 1024.0, 'f', 1));
  result += tr("First Submission: %1\n").arg(attrs["first_submission_date"].toInt() == 0
      ? tr("(unknown)") : QDateTime::fromSecsSinceEpoch(attrs["first_submission_date"].toInt()).toString("yyyy-MM-dd"));
  result += tr("\nDetection:\n");
  result += tr("  Malicious: %1\n").arg(malicious);
  result += tr("  Suspicious: %1\n").arg(suspicious);
  result += tr("  Undetected: %1\n").arg(undetected);
  result += tr("  Harmless: %1\n").arg(harmless);

  if (malicious > 0) {
    QStringList engines;
    QJsonObject results = attrs["last_analysis_results"].toObject();
    for (auto it = results.begin(); it != results.end(); ++it) {
      if (it.value().toObject()["category"].toString() == "malicious")
        engines << it.key();
    }
    if (!engines.isEmpty())
      result += tr("\nDetected by:\n  %1\n").arg(engines.join(", "));
  }

  m_vtResult->setText(result);
}

void ToolsPage::showCirclResult(const QByteArray &data) {
  QJsonDocument doc = QJsonDocument::fromJson(data);
  QJsonObject obj = doc.object();

  if (obj.isEmpty()) {
    m_circlResult->setText(tr("Hash not found in CIRCL database."));
    return;
  }

  QString sha256 = obj["SHA-256"].toString();
  QString md5 = obj["MD5"].toString();
  QString fileName = obj["FileName"].toString();
  QString knownMalicious = obj["KnownMalicious"].toString();

  QJsonArray parents = obj["parents"].toArray();
  QStringList parentList;
  for (const auto &p : parents)
    parentList << p.toString();

  QString result;
  result += tr("SHA256: %1\n").arg(sha256);
  if (!md5.isEmpty()) result += tr("MD5: %1\n").arg(md5);
  if (!fileName.isEmpty()) result += tr("File Name: %1\n").arg(fileName);
  result += tr("Known Malicious: %1\n").arg(knownMalicious.isEmpty() ? tr("No") : tr("Yes"));
  if (!parentList.isEmpty())
    result += tr("Known Parents:\n  %1\n").arg(parentList.join("\n  "));

  m_circlResult->setText(result);
}
