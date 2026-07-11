// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SCANSUMMARYDIALOG_HPP
#define SCANSUMMARYDIALOG_HPP

#include <QDialog>
#include <QTableWidget>
#include <QPushButton>

struct ScanResult {
    QString path;
    QString threatName;
    int pid;
    bool isClean;
};

class ScanSummaryDialog : public QDialog {
    Q_OBJECT
public:
    explicit ScanSummaryDialog(const QVector<ScanResult> &results, QWidget *parent = nullptr);
    ~ScanSummaryDialog() = default;

private slots:
    void onTerminateAll();
    void onWhitelistAll();

private:
    QVector<ScanResult> m_results;
    QTableWidget *m_table;
};

#endif // SCANSUMMARYDIALOG_HPP
