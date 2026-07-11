// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SCANDASHBOARDPAGE_HPP
#define SCANDASHBOARDPAGE_HPP

#include <QDateTime>
#include <QWidget>
#include <QTimer>
#include <QVector>

class QTableWidget;
class QVBoxLayout;
class QLabel;
class QProgressBar;

struct ScanTask {
    int id = -1;
    QString path;
    int type = 0; // 1=Quick, 2=Full, 3=Custom, 4=Process
    int filesScanned = 0;
    int threatsFound = 0;
    int progress = 0;
    bool active = false;
    QString status;
    QDateTime startTime;
};

class ScanDashboardPage : public QWidget {
    Q_OBJECT
public:
    explicit ScanDashboardPage(QWidget *parent = nullptr);
    ~ScanDashboardPage();

    void reloadTheme();

    // Called by ScannerPage when a scan is requested
    void addScanToQueue(int type, const QString &path);
    void onScanStarted(const QString &path);
    void onScanProgress(int filesScanned, int threatsFound);
    void onScanComplete(int totalFiles, int totalThreats);
    void onScanCancelled();
    void onFileScanned(const QString &filePath);

signals:
    void requestScan(int type, const QString &path);
    void requestCancelScan();

private:
    void setupUI();
    void refreshTables();
    void updateActiveScansTable();
    void updateQueueTable();
    void updateHistoryTable();
    QString formatScanType(int type) const;
    QString formatTime(const QDateTime &dt) const;

    QVBoxLayout *mainLayout = nullptr;
    QTableWidget *activeTable = nullptr;
    QTableWidget *queueTable = nullptr;
    QTableWidget *historyTable = nullptr;
    QLabel *activeLabel = nullptr;
    QLabel *queueLabel = nullptr;
    QLabel *historyLabel = nullptr;

    QVector<ScanTask> activeScans;
    QVector<ScanTask> queuedScans;
    QVector<ScanTask> historyScans;
    int nextScanId = 1;

    QTimer *refreshTimer = nullptr;
    QVector<QString> m_lastScannedFiles;
    QDialog *m_activeDetailDlg = nullptr;
    QLabel *m_dlgCurrentFile = nullptr;
    QTableWidget *m_dlgFileTable = nullptr;

    // DB history
    void showScanDetailDialog(const ScanTask &task);
    void showActiveScanDetailDialog();
    void loadHistoryFromDB();
};

#endif // SCANDASHBOARDPAGE_HPP