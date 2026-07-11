// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef MAINWINDOW_HPP
#define MAINWINDOW_HPP

#include <QMainWindow>
#include <QSystemTrayIcon>
#include <QProgressDialog>
#include <QSet>
#include <QTimer>
#include <QVBoxLayout>
#include <QVariantMap>

namespace Ui {
class MainWindow;
}

#include "ScanResultDialog.hpp"
#include "ScanSummaryDialog.hpp"

class SignatureDatabase;
class UpdateManager;
class DashboardPage;
class ScanDashboardPage;
class ScannerPage;
class ProtectionPage;
class ToolsPage;
class SettingsPage;
class AboutPage;
class SandboxPage;
class TrayIcon;
class NetworkPage;

class MainWindow : public QMainWindow {
  Q_OBJECT

public:
  explicit MainWindow(SignatureDatabase &db, QWidget *parent = nullptr);
  ~MainWindow();

  void addLog(const QString &message, const QVariantMap &meta = QVariantMap());
  void updateStatusUI();
  void checkSystemHealth();
  void setStatus(const QString &status,
                 const QString &color = "#2ecc71"); // Modified signature
  void setTrayIconWrapper(TrayIcon *tray) { trayWrapper = tray; }
  void promptScan(const QString &deviceName);
  void addRealTimeActivity(int count);
  void setSilentUpdate(bool silent) { m_silentUpdate = silent; }
  void onDatabaseChanged();

public slots:
  void onHeuristicThreatFound(const QString &filePath,
                              const QString &threatName, const QString &source);

  // Scan progress slots (called by logic)
  Q_INVOKABLE void setBatchProcessScan(bool enabled);
  void onScanStarted(const QString &path);
  void onScanProgress(int filesScanned, int threatsFound);
  void onScanCancelled();
  void onFileScanned(const QString &filePath);
  void onScanComplete(int totalFiles, int totalThreats);
  void onScannerVirusFound(const QString &filePath, const QString &virusName,
                           const QString &source);
  void onProcessThreatFound(int pid, const QString &filePath,
                            const QString &threatName);
  void onProcessScanned(int pid, const QString &filePath, bool isClean,
                        const QString &threatName);

protected:
  void closeEvent(QCloseEvent *event) override;

signals:
  void scanRequested(int type, const QString &path);
  void cancelScanRequested();
  void pauseScanRequested();
  void resumeScanRequested();
  void requestNotification(const QString &title, const QString &msg,
                           QSystemTrayIcon::MessageIcon iconType);

private slots:
  void onSidebarItemClicked(int index);
  void onQuarantineClicked();
  void onWhitelistClicked();
  void onRepairDriveClicked();
private:
  void setupConnections();
  void animatePageEntrance(QWidget *page);

  void setSidebarBadge(int index, bool show);
  void setSidebarIcon(int index, const QString &iconPath);

  Ui::MainWindow *ui;
  SignatureDatabase &signatureDb;
  UpdateManager *updateManager;
  bool m_silentUpdate = false;
  int priorSignatureCount = 0;          // Track count before update
  QList<ThreatInfo> currentScanThreats; // Accumulate threats during scan
  int currentScanId = -1;               // Track current scan in database
  int m_currentScanType = -1;           // Track current scan type for progress
  QString lastScanPath;                 // Store path to update record later

  // Pages
  DashboardPage *dashboardPage;
  ScanDashboardPage *scanDashboardPage;
  ScannerPage *scannerPage;
  ProtectionPage *protectionPage;
  ToolsPage *toolsPage;
  SettingsPage *settingsPage;
  AboutPage *aboutPage;
  SandboxPage *sandboxPage;
  NetworkPage *networkPage;
  QWidget *historyPage; // Keeping this simple for now, or could make a class

  TrayIcon *trayWrapper = nullptr;
  QVector<ScanResult> m_processResults;
  bool m_isBatchProcessScan = false;
  QProgressDialog *progressDialog = nullptr;
  QMap<int, QString> m_sidebarIconPaths;
  QSet<int> m_sidebarBadges;
  QTimer *m_badgePulseTimer = nullptr;

  // Notification center
  QPushButton *m_notifBell = nullptr;
  QLabel *m_notifBadge = nullptr;
  QFrame *m_notifPopup = nullptr;
  QVBoxLayout *m_notifList = nullptr;
  int m_unreadCount = 0;
  void addNotification(const QString &title, const QString &desc,
                       const QString &type, const QString &actionData = QString());
  void clearNotifs();
  void updateNotifBadge();
};

#endif // MAINWINDOW_HPP
