// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SCANRESULTDIALOG_HPP
#define SCANRESULTDIALOG_HPP

#include <QDialog>
#include <QList>
#include <QPair>
#include <QString>

class QTableWidget;

struct ThreatInfo {
  QString path;
  QString name;
  QString source;
};

class ScanResultDialog : public QDialog {
  Q_OBJECT
public:
  enum Action { None, QuarantineAll, DeleteAll, SandboxAll };

  explicit ScanResultDialog(const QList<ThreatInfo> &threats,
                            QWidget *parent = nullptr);

  Action getSelectedAction() const { return selectedAction; }
  QStringList getSandboxPaths() const;

private:
  QTableWidget *table;
  Action selectedAction = None;
  QList<ThreatInfo> m_threats;
};

#endif // SCANRESULTDIALOG_HPP
