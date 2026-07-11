// SPDX-License-Identifier: GPL-3.0-or-later

#include "ThemeManager.hpp"
#include <QApplication>
#include <QFont>
#include <QPalette>

ThemeManager &ThemeManager::instance() {
  static ThemeManager inst;
  return inst;
}

QString ThemeManager::color(const QString &key) const {
  return palettes.value(currentTheme).value(key, "#000000");
}

ThemeManager::ThemeManager() : currentTheme("dark") { initializePalettes(); }

void ThemeManager::initializePalettes() {
  palettes["dark"] = {
    {"bg_primary",    "#0f172a"},
    {"bg_secondary",  "#1e293b"},
    {"bg_tertiary",   "#334155"},
    {"bg_card",       "rgba(30,41,59,0.95)"},
    {"bg_card_hover", "rgba(30,41,59,1.0)"},
    {"bg_input",      "#1e293b"},
    {"text_primary",  "#f1f5f9"},
    {"text_secondary","#94a3b8"},
    {"text_muted",    "#64748b"},
    {"border",        "#334155"},
    {"border_focus",  "#f97316"},
    {"accent",        "#f97316"},
    {"accent_hover",  "#ea580c"},
    {"accent_pressed","#d97706"},
    {"success",       "#2ecc71"},
    {"warning",       "#f59e0b"},
    {"danger",        "#ef4444"},
    {"sidebar_bg",    "#1e293b"},
    {"sidebar_border","#334155"},
    {"sidebar_text",  "#94a3b8"},
    {"sidebar_text_sel","#ffffff"},
    {"sidebar_hover", "#334155"},
    {"scroll_bg",     "#1e293b"},
    {"scroll_handle", "#475569"},
    {"progress_bg",   "#1e293b"},
    {"progress_fill", "#f97316"},
    {"tab_bg",        "#1e293b"},
    {"tab_selected",  "#f97316"},
    {"tab_text",      "#94a3b8"},
    {"tab_text_sel",  "#ffffff"},
  };

  palettes["light"] = {
    {"bg_primary",    "#f8fafc"},
    {"bg_secondary",  "#ffffff"},
    {"bg_tertiary",   "#f1f5f9"},
    {"bg_card",       "#ffffff"},
    {"bg_card_hover", "#f8fafc"},
    {"bg_input",      "#ffffff"},
    {"text_primary",  "#1e293b"},
    {"text_secondary","#64748b"},
    {"text_muted",    "#94a3b8"},
    {"border",        "#e2e8f0"},
    {"border_focus",  "#3b82f6"},
    {"accent",        "#3b82f6"},
    {"accent_hover",  "#2563eb"},
    {"accent_pressed","#1d4ed8"},
    {"success",       "#22c55e"},
    {"warning",       "#eab308"},
    {"danger",        "#ef4444"},
    {"sidebar_bg",    "#ffffff"},
    {"sidebar_border","#e2e8f0"},
    {"sidebar_text",  "#64748b"},
    {"sidebar_text_sel","#1e40af"},
    {"sidebar_hover", "#f1f5f9"},
    {"scroll_bg",     "#f1f5f9"},
    {"scroll_handle", "#cbd5e1"},
    {"progress_bg",   "#e2e8f0"},
    {"progress_fill", "#3b82f6"},
    {"tab_bg",        "#f1f5f9"},
    {"tab_selected",  "#3b82f6"},
    {"tab_text",      "#64748b"},
    {"tab_text_sel",  "#ffffff"},
  };

  palettes["dark_amoled"] = {
    {"bg_primary",    "#000000"},
    {"bg_secondary",  "#0a0a0a"},
    {"bg_tertiary",   "#1a1a1a"},
    {"bg_card",       "rgba(10,10,10,0.95)"},
    {"bg_card_hover", "rgba(10,10,10,1.0)"},
    {"bg_input",      "#0a0a0a"},
    {"text_primary",  "#ffffff"},
    {"text_secondary","#bbbbbb"},
    {"text_muted",    "#666666"},
    {"border",        "#222222"},
    {"border_focus",  "#f97316"},
    {"accent",        "#f97316"},
    {"accent_hover",  "#ea580c"},
    {"accent_pressed","#d97706"},
    {"success",       "#2ecc71"},
    {"warning",       "#f59e0b"},
    {"danger",        "#ef4444"},
    {"sidebar_bg",    "#000000"},
    {"sidebar_border","#1a1a1a"},
    {"sidebar_text",  "#888888"},
    {"sidebar_text_sel","#ffffff"},
    {"sidebar_hover", "#1a1a1a"},
    {"scroll_bg",     "#000000"},
    {"scroll_handle", "#333333"},
    {"progress_bg",   "#0a0a0a"},
    {"progress_fill", "#f97316"},
    {"tab_bg",        "#0a0a0a"},
    {"tab_selected",  "#f97316"},
    {"tab_text",      "#888888"},
    {"tab_text_sel",  "#ffffff"},
  };

  palettes["light_amoled"] = {
    {"bg_primary",    "#ffffff"},
    {"bg_secondary",  "#fafafa"},
    {"bg_tertiary",   "#f0f0f0"},
    {"bg_card",       "#ffffff"},
    {"bg_card_hover", "#fafafa"},
    {"bg_input",      "#ffffff"},
    {"text_primary",  "#000000"},
    {"text_secondary","#444444"},
    {"text_muted",    "#999999"},
    {"border",        "#e0e0e0"},
    {"border_focus",  "#f97316"},
    {"accent",        "#f97316"},
    {"accent_hover",  "#ea580c"},
    {"accent_pressed","#d97706"},
    {"success",       "#2ecc71"},
    {"warning",       "#f59e0b"},
    {"danger",        "#ef4444"},
    {"sidebar_bg",    "#ffffff"},
    {"sidebar_border","#e0e0e0"},
    {"sidebar_text",  "#666666"},
    {"sidebar_text_sel","#000000"},
    {"sidebar_hover", "#f0f0f0"},
    {"scroll_bg",     "#f5f5f5"},
    {"scroll_handle", "#cccccc"},
    {"progress_bg",   "#f0f0f0"},
    {"progress_fill", "#f97316"},
    {"tab_bg",        "#f5f5f5"},
    {"tab_selected",  "#f97316"},
    {"tab_text",      "#666666"},
    {"tab_text_sel",  "#000000"},
  };
}

QString ThemeManager::buildStylesheet() const {
  auto p = palettes.value(currentTheme, palettes["dark"]);

  auto c = [&](const QString &k) -> QString {
    return p.value(k, "#000");
  };

  int R = 12, R2 = 8, R3 = 8;

  return QString(R"(
    * {
      font-family: "Noto Sans", "Ubuntu", "Cantarell", "Segoe UI", "SF Pro Display", sans-serif;
      font-size: 13px;
    }

    QMainWindow { background-color: %1; }
    QWidget { background-color: transparent; color: %2; }
    QLabel { color: %2; background: transparent; }
    QFrame { background: transparent; }

    QWidget#sidebar {
      background-color: %3;
      border-right: 1px solid %4;
    }
    QWidget#sidebar QLabel#logoLabel {
      font-size: 18px; font-weight: 900; letter-spacing: 2px; color: %2;
    }
    QWidget#sidebar QLabel#sidebarStatusLabel {
      color: %7; font-weight: bold; font-size: 12px;
    }
    QWidget#sidebar QLabel#sidebarVersionLabel {
      color: %5; font-size: 11px;
    }

    QListWidget#sidebarList {
      background: transparent; border: none; outline: none;
      padding: 8px 0;
    }
    QListWidget#sidebarList::item {
      padding: 8px 16px; color: %8; border-left: 3px solid transparent;
      margin: 2px 8px; border-radius: %18px;
      font-size: 13px; font-weight: 500;
    }
    QListWidget#sidebarList::item:selected {
      background-color: %10; border-left: 3px solid %7;
      color: %9; font-weight: 700;
    }
    QListWidget#sidebarList::item:hover:!selected {
      background-color: %10; border-radius: %18px;
    }

    QPushButton {
      background-color: %7; color: #fff; border: none;
      padding: 10px 22px; border-radius: %19px;
      font-weight: 600; font-size: 13px;
    }
    QPushButton:hover { background-color: %12; }
    QPushButton:pressed { background-color: %13; }
    QPushButton:disabled { background-color: %5; color: %11; }
    QPushButton#dangerBtn { background-color: %16; }
    QPushButton#dangerBtn:hover { background-color: #dc2626; }
    QPushButton#successBtn { background-color: %14; }
    QPushButton#successBtn:hover { background-color: #059669; }
    QPushButton#warningBtn { background-color: %15; }
    QPushButton#warningBtn:hover { background-color: #d97706; }
    QPushButton#ghostBtn {
      background-color: transparent; color: %7; border: 1px solid %7;
    }
    QPushButton#ghostBtn:hover { background-color: rgba(59,130,246,0.1); }

    QPushButton#sideBtn {
      background: transparent; color: %8; border: none;
      border-left: 3px solid transparent;
      padding: 10px 18px; font-size: 13px; font-weight: 600;
      text-align: left; border-radius: 0;
    }
    QPushButton#sideBtn:hover {
      background-color: %10;
    }
    QPushButton#sideBtn:checked {
      background-color: %10; color: %9; border-left: 3px solid %7;
    }

    QGroupBox {
      color: %7; font-weight: 600; font-size: 13px;
      margin-top: 16px; padding-top: 28px;
      border: 1px solid %6; border-radius: %18px;
      background-color: rgba(0,0,0,0.08);
    }
    QGroupBox::title {
      subcontrol-origin: margin; left: 16px; padding: 0 8px;
    }

    QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QPlainTextEdit {
      background-color: %17; color: %2;
      border: 1px solid %6; border-radius: %20px;
      padding: 10px 14px; font-size: 13px;
    }
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border: 2px solid %7; }
    QComboBox::drop-down {
      border: none; background-color: %10; border-radius: 0 %20px %20px 0; width: 30px;
    }
    QComboBox::down-arrow {
      image: none;
      border-left: 5px solid transparent; border-right: 5px solid transparent;
      border-top: 6px solid %5; margin-right: 8px;
    }

    QHeaderView::section {
      background-color: %3; color: %5; padding: 10px 14px;
      border: none; border-bottom: 1px solid %6;
      font-weight: 600; font-size: 12px;
    }
    QTableWidget {
      background-color: %1; color: %2;
      gridline-color: %3; border: 1px solid %6; border-radius: %19px;
    }
    QTableWidget::item { padding: 8px 12px; }
    QTableWidget::item:selected { background-color: %7; color: #fff; }

    QScrollBar:vertical { background: transparent; width: 8px; margin: 0; }
    QScrollBar::handle:vertical { background: %21; border-radius: 4px; min-height: 40px; }
    QScrollBar::handle:vertical:hover { background: %7; }
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
    QScrollBar:horizontal { background: transparent; height: 8px; margin: 0; }
    QScrollBar::handle:horizontal { background: %21; border-radius: 4px; min-width: 40px; }
    QScrollBar::handle:horizontal:hover { background: %7; }
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }

    QProgressBar {
      background-color: %22; border: none; border-radius: %20px;
      text-align: center; color: %2; font-size: 11px; font-weight: 600;
      height: 12px;
    }
    QProgressBar::chunk {
      background-color: %23; border-radius: %20px;
    }

    QCheckBox::indicator { width: 18px; height: 18px; border-radius: 4px; }
    QCheckBox::indicator:unchecked {
      border: 2px solid %5; background: transparent;
    }
    QCheckBox::indicator:checked {
      background-color: %7; border: 2px solid %7;
    }

    QTabWidget::pane { border: 1px solid %6; background-color: %1; border-radius: %20px; }
    QTabBar::tab {
      background-color: transparent; color: %5;
      padding: 10px 24px; border: none; font-size: 12px; font-weight: 500;
    }
    QTabBar::tab:selected { color: %2; font-weight: 600; border-bottom: 2px solid %7; }
    QTabBar::tab:hover:!selected { color: %2; }

    QMenu {
      background-color: %3; color: %2;
      border: 1px solid %6; border-radius: %20px; padding: 6px;
    }
    QMenu::item { padding: 10px 28px; border-radius: 4px; }
    QMenu::item:selected { background-color: %7; color: #fff; }
    QMenu::separator { height: 1px; background: %6; margin: 6px 12px; }

    QToolTip {
      background-color: %3; color: %2;
      border: 1px solid %7; padding: 8px 12px; border-radius: 6px; font-size: 12px;
    }

    QStatusBar {
      background-color: %3; color: %5;
      border-top: 1px solid %6; font-size: 12px;
    }

    QDialog { background-color: %1; }

    QListWidget {
      background: transparent; border: 1px solid %6;
      border-radius: %20px; outline: none; padding: 4px;
    }
    QListWidget::item { padding: 8px 12px; border-radius: 4px; color: %2; }
    QListWidget::item:selected { background-color: %7; color: #fff; }
    QListWidget::item:hover:!selected { background-color: %10; }

    QSplitter::handle { background-color: %6; }
    QScrollArea { border: none; background: transparent; }
  )")
  .arg(c("bg_primary"))
  .arg(c("text_primary"))
  .arg(c("bg_secondary"))
  .arg(c("sidebar_border"))
  .arg(c("text_secondary"))
  .arg(c("border"))
  .arg(c("accent"))
  .arg(c("sidebar_text"))
  .arg(c("sidebar_text_sel"))
  .arg(c("sidebar_hover"))
  .arg(c("text_muted"))
  .arg(c("accent_hover"))
  .arg(c("accent_pressed"))
  .arg(c("success"))
  .arg(c("warning"))
  .arg(c("danger"))
  .arg(c("bg_input"))
  .arg(QString::number(R))
  .arg(QString::number(R2))
  .arg(QString::number(R3))
  .arg(c("scroll_handle"))
  .arg(c("progress_bg"))
  .arg(c("progress_fill"));
}

QString ThemeManager::detectSystemTheme() const {
  if (auto *app = qobject_cast<QApplication *>(qApp)) {
    auto palette = app->palette();
    auto bg = palette.color(QPalette::Window);
    return (bg.lightness() < 128) ? "dark" : "light";
  }
  return "dark";
}

void ThemeManager::applyTheme() {
  applyTheme("system");
}

void ThemeManager::applyTheme(const QString &themeName) {
  QString resolved = (themeName == "system") ? detectSystemTheme() : themeName;
  if (!palettes.contains(resolved)) {
    qWarning() << "Theme not found:" << resolved;
    return;
  }
  currentTheme = resolved;
  qApp->setStyleSheet(buildStylesheet());
  emit themeChanged(currentTheme);
}

QStringList ThemeManager::availableThemes() const {
  QStringList list = palettes.keys();
  list.prepend("system");
  return list;
}

QString ThemeManager::getCurrentTheme() const {
  return currentTheme;
}
