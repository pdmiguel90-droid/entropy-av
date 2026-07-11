// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SCANNERPAGE_HPP
#define SCANNERPAGE_HPP

#include <QLabel>
#include <QMap>
#include <QProgressBar>
#include <QPushButton>
#include <QWidget>

namespace Ui {
class ScannerPage;
}

class ScannerPage : public QWidget {
  Q_OBJECT

public:
  explicit ScannerPage(QWidget *parent = nullptr);
  ~ScannerPage();

  void updateScanStatus(const QString &status);
  void updateProgress(int value);
  void showProgress(bool show);
  void setStatsText(const QString &text);
  void updateCurrentFile(const QString &file);
  void updateProgress(int type, int value);
  void showProgress(int type, bool show);
  void reloadTheme();

signals:
  void requestScan(int type, const QString &path = QString());
  void requestCancelScan();
  void requestPauseScan();
  void requestResumeScan();

private slots:
  void onQuickScanClicked();
  void onFullScanClicked();
  void onCustomScanClicked();
  void onProcessScanClicked();
  void onCancelClicked();
  void refreshDeviceList();
  void onRefreshDevicesClicked();
  void onExtractDeviceClicked();
  void onMountDeviceClicked();

private:
  Ui::ScannerPage *ui;
  struct ScanUI {
    QProgressBar *bar;
    QLabel *fileLabel;
    QPushButton *startBtn;
    QPushButton *cancelBtn;
    QPushButton *pauseBtn;
  };
  QMap<int, ScanUI> scanUIs;
  int activeScanType = -1;

  QWidget *createScanItem(QString title, QString desc, QString icon, int type);
  QVector<QWidget *> m_scanItems;
};

#endif // SCANNERPAGE_HPP
