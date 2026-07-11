// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef STYLEDDIALOG_HPP
#define STYLEDDIALOG_HPP

#include <QString>
#include <QWidget>

class QMessageBox;

class StyledDialog {
public:
    static void information(QWidget *parent, const QString &title,
                            const QString &text);
    static void warning(QWidget *parent, const QString &title,
                        const QString &text);
    static void critical(QWidget *parent, const QString &title,
                         const QString &text);
    static bool question(QWidget *parent, const QString &title,
                         const QString &text);
    static void about(QWidget *parent, const QString &title,
                      const QString &text);

    // For builder pattern (QMessageBox with custom buttons)
    static void applyTheme(QMessageBox &msg);

private:
    static QString buttonStylesheet();
};

#endif
