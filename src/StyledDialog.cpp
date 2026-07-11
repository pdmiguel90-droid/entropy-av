// SPDX-License-Identifier: GPL-3.0-or-later

#include "StyledDialog.hpp"
#include "ThemeManager.hpp"
#include <QMessageBox>
#include <QPushButton>
#include <QApplication>

void StyledDialog::applyTheme(QMessageBox &msg) {
    auto &tm = ThemeManager::instance();
    QString bg = tm.color("bg_secondary");
    QString text = tm.color("text_primary");
    QString accent = tm.color("accent");
    QString border = tm.color("border");

    msg.setStyleSheet(QString(R"(
        QMessageBox {
            background-color: %1;
            color: %2;
        }
        QMessageBox QLabel {
            color: %2;
            font-size: 13px;
            padding: 8px;
        }
        QPushButton {
            background-color: %3;
            color: #ffffff;
            border: none;
            padding: 8px 22px;
            border-radius: 6px;
            font-weight: 600;
            font-size: 12px;
            min-width: 80px;
        }
        QPushButton:hover {
            background-color: %4;
        }
        QPushButton:pressed {
            background-color: %5;
        }
    )").arg(bg, text, accent,
           tm.color("accent_hover"),
           tm.color("accent_pressed")));
}

void StyledDialog::information(QWidget *parent, const QString &title,
                                const QString &text) {
    QMessageBox msg(parent);
    msg.setWindowTitle(title);
    msg.setText(text);
    msg.setIcon(QMessageBox::Information);
    applyTheme(msg);
    msg.exec();
}

void StyledDialog::warning(QWidget *parent, const QString &title,
                            const QString &text) {
    QMessageBox msg(parent);
    msg.setWindowTitle(title);
    msg.setText(text);
    msg.setIcon(QMessageBox::Warning);
    applyTheme(msg);
    msg.exec();
}

void StyledDialog::critical(QWidget *parent, const QString &title,
                             const QString &text) {
    QMessageBox msg(parent);
    msg.setWindowTitle(title);
    msg.setText(text);
    msg.setIcon(QMessageBox::Critical);
    applyTheme(msg);
    msg.exec();
}

bool StyledDialog::question(QWidget *parent, const QString &title,
                             const QString &text) {
    QMessageBox msg(parent);
    msg.setWindowTitle(title);
    msg.setText(text);
    msg.setIcon(QMessageBox::Question);
    msg.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
    msg.setDefaultButton(QMessageBox::No);
    applyTheme(msg);
    return msg.exec() == QMessageBox::Yes;
}

void StyledDialog::about(QWidget *parent, const QString &title,
                          const QString &text) {
    QMessageBox msg(parent);
    msg.setWindowTitle(title);
    msg.setText(text);
    msg.setIcon(QMessageBox::Information);
    applyTheme(msg);
    msg.exec();
}
