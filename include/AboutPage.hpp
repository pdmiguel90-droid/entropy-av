// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef ABOUTPAGE_HPP
#define ABOUTPAGE_HPP

#include <QLabel>
#include <QTimer>
#include <QVector>
#include <QWidget>

class QListWidget;
class QStackedWidget;
class QTextBrowser;

namespace Ui {
class AboutPage;
}

class AboutPage : public QWidget {
  Q_OBJECT

public:
  explicit AboutPage(QWidget *parent = nullptr);
  ~AboutPage();

  void refreshSignatureCounts();
  void reloadTheme();

private:
  QWidget *buildOverviewPage();
  QWidget *buildFeaturesPage();
  QWidget *buildArchitecturePage();
  QWidget *buildStatsPage();
  QWidget *buildTechPage();
  QWidget *buildHelpPage();
  QWidget *buildDonatePage();
  void refreshStats();

  Ui::AboutPage *ui;
  QVector<QLabel *> m_featLabels;
  QVector<QLabel *> m_statValueLabels;
  QTimer m_statsTimer;

  // Sidebar & Stack
  QListWidget *m_sidebar = nullptr;
  QStackedWidget *m_stack = nullptr;

  // Help sub-components
  QListWidget *m_helpNav = nullptr;
  QTextBrowser *m_helpView = nullptr;
};

#endif // ABOUTPAGE_HPP
