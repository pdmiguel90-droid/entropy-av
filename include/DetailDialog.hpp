// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef DETAILDIALOG_HPP
#define DETAILDIALOG_HPP

#include <QDialog>
#include <QVector>
#include <QPair>
#include <QString>

class QFormLayout;

class DetailDialog : public QDialog {
    Q_OBJECT
public:
    explicit DetailDialog(const QString &title,
                          const QVector<QPair<QString, QString>> &fields,
                          QWidget *parent = nullptr);
};

#endif // DETAILDIALOG_HPP
