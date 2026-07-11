// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef TOOLSPAGE_HPP
#define TOOLSPAGE_HPP

#include <QPushButton>
#include <QString>
#include <QWidget>
#include <QLineEdit>
#include <QTextEdit>
#include <QTabWidget>
#include <QNetworkAccessManager>
#include <QLabel>

class QTableWidget;

namespace Ui {
class ToolsPage;
}

class ToolsPage : public QWidget {
  Q_OBJECT

public:
  explicit ToolsPage(QWidget *parent = nullptr);
  ~ToolsPage();
  void reloadTheme();

signals:
  void quarantineClicked();
  void whitelistClicked();
  void repairDriveClicked();

public:
  void showBrowserInstructions(const QString &browser);
  void showInstallGuide(const QString &browser);

private:
  Ui::ToolsPage *ui;
  QPushButton *createTool(QString name, QString iconPath,
                          const std::function<void()> &func);
  QVector<QPushButton *> m_toolBtns;
  QVector<QWidget *> m_extPanels;
  QStringList m_extNames;

  // Threat Intelligence
  QTabWidget *m_threatTab = nullptr;
  QLineEdit *m_mbHashInput = nullptr;
  QTextEdit *m_mbResult = nullptr;
  QLineEdit *m_vtHashInput = nullptr;
  QLineEdit *m_vtApiKeyInput = nullptr;
  QTextEdit *m_vtResult = nullptr;
  QLineEdit *m_circlHashInput = nullptr;
  QTextEdit *m_circlResult = nullptr;
  QNetworkAccessManager m_net;
  void lookupMalwareBazaar(const QString &hash);
  void lookupVirusTotal(const QString &hash);
  void lookupCircl(const QString &hash);
  void showMbResult(const QByteArray &data);
  void showVtResult(const QByteArray &data);
  void showCirclResult(const QByteArray &data);
  QWidget *createMbTab();
  QWidget *createVtTab();
  QWidget *createCirclTab();
  QWidget *createCloudHistoryTab();

  QTableWidget *m_cloudHistoryTable = nullptr;
  void refreshCloudHistory();

  // Cloud Batch Scan
  QTableWidget *m_cloudTable = nullptr;
  QLabel *m_cloudStats = nullptr;
  int m_cloudPending = 0;
  int m_cloudChecking = 0;
  int m_cloudClean = 0;
  int m_cloudDetected = 0;
  void addCloudRow(const QString &filePath);
  void updateCloudRow(int row, const QString &status,
                      const QString &threat, const QString &source);
  void updateCloudStats();
};

#endif // TOOLSPAGE_HPP
