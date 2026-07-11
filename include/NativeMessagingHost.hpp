// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef NATIVEMESSAGINGHOST_HPP
#define NATIVEMESSAGINGHOST_HPP

#include <QObject>
#include <QJsonObject>

class NativeMessagingHost : public QObject {
    Q_OBJECT
public:
    explicit NativeMessagingHost(QObject *parent = nullptr);
    int run();

private:
    QJsonObject readMessage();
    void sendMessage(const QJsonObject &message);
    void handleMessage(const QJsonObject &message);
};

#endif // NATIVEMESSAGINGHOST_HPP
