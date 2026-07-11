// SPDX-License-Identifier: GPL-3.0-or-later

#include "DetailDialog.hpp"
#include "ThemeManager.hpp"
#include <QApplication>
#include <QClipboard>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

DetailDialog::DetailDialog(const QString &title,
                           const QVector<QPair<QString, QString>> &fields,
                           QWidget *parent)
    : QDialog(parent) {
    setWindowTitle(title);
    resize(520, 300);
    setMinimumWidth(400);

    auto C = [](const QString &k) { return ThemeManager::instance().color(k); };
    setStyleSheet(QString("background-color: %1; color: %2;")
                      .arg(C("bg_secondary"), C("text_primary")));

    QVBoxLayout *mainLayout = new QVBoxLayout(this);
    mainLayout->setSpacing(12);

    QLabel *header = new QLabel(title, this);
    header->setStyleSheet(QString("font-size: 16px; font-weight: 700; color: %1;")
                              .arg(C("accent")));
    mainLayout->addWidget(header);

    QFormLayout *form = new QFormLayout();
    form->setLabelAlignment(Qt::AlignLeft);
    form->setSpacing(8);
    form->setContentsMargins(0, 0, 0, 0);

    for (const auto &pair : fields) {
        if (pair.second.isEmpty())
            continue;

        QLabel *label = new QLabel(pair.first + ":", this);
        label->setStyleSheet(QString("font-weight: 600; color: %1; font-size: 12px;")
                                 .arg(C("text_muted")));
        label->setFixedWidth(140);

        QLineEdit *value = new QLineEdit(pair.second, this);
        value->setReadOnly(true);
        value->setStyleSheet(QString(
            "QLineEdit { background: %1; border: 1px solid %2; border-radius: 4px; "
            "padding: 4px 8px; color: %3; font-size: 12px; font-family: monospace; }"
            "QLineEdit:focus { border-color: %4; }")
            .arg(C("bg_primary"), C("border"), C("text_primary"), C("accent")));
        value->setCursorPosition(0);
        form->addRow(label, value);
    }

    mainLayout->addLayout(form);
    mainLayout->addStretch();

    QHBoxLayout *btnLayout = new QHBoxLayout();
    btnLayout->addStretch();

    QPushButton *copyBtn = new QPushButton(tr("Copy All"), this);
    copyBtn->setObjectName("ghostBtn");
    connect(copyBtn, &QPushButton::clicked, this, [this, fields]() {
        QStringList lines;
        for (const auto &pair : fields)
            lines << pair.first + ": " + pair.second;
        QApplication::clipboard()->setText(lines.join("\n"));
    });
    btnLayout->addWidget(copyBtn);

    QPushButton *closeBtn = new QPushButton(tr("Close"), this);
    closeBtn->setObjectName("successBtn");
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    btnLayout->addWidget(closeBtn);

    mainLayout->addLayout(btnLayout);
}
