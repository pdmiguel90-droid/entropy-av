// SPDX-License-Identifier: GPL-3.0-or-later

#include "NativeMessagingHost.hpp"
#include "Scanner.hpp"
#include "SignatureDatabase.hpp"
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QStandardPaths>
#include <QFile>
#include <QCryptographicHash>
#include <QLocalSocket>
#include <QUrl>
#include <memory>
#include <iostream>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

NativeMessagingHost::NativeMessagingHost(QObject *parent) : QObject(parent) {
}

QJsonObject NativeMessagingHost::readMessage() {
    uint32_t length = 0;
    std::cin.read(reinterpret_cast<char*>(&length), 4);
    
    if (length == 0 || length > 10 * 1024 * 1024) {
        return QJsonObject(); // Invalid or too large
    }

    QByteArray buffer;
    buffer.resize(length);
    std::cin.read(buffer.data(), length);

    QJsonDocument doc = QJsonDocument::fromJson(buffer);
    return doc.object();
}

void NativeMessagingHost::sendMessage(const QJsonObject &message) {
    QJsonDocument doc(message);
    QByteArray data = doc.toJson(QJsonDocument::Compact);
    uint32_t length = data.size();
    
    std::cout.write(reinterpret_cast<const char*>(&length), 4);
    std::cout.write(data.data(), length);
    std::cout.flush();
}

void NativeMessagingHost::handleMessage(const QJsonObject &message) {
    QString command = message["command"].toString();

    // ── Shared: lazy-load DB once ─────────────────────────────────────────────
    static std::unique_ptr<SignatureDatabase> s_db;
    static std::unique_ptr<Scanner> s_scanner;
    if (!s_db) {
        s_db = std::make_unique<SignatureDatabase>();
        QString dbPath = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/db";
        s_db->loadFromDir(dbPath);
        s_scanner = std::make_unique<Scanner>(*s_db);
    }

    // ── scan: escanear un archivo (descarga) ──────────────────────────────────
    if (command == "scan") {
        QString filePath = message["filePath"].toString();
        QString downloadId = message["downloadId"].toString();

        // Compute hash and size upfront
        QString hash;
        qint64 fsize = 0;
        QFile hFile(filePath);
        if (hFile.open(QIODevice::ReadOnly)) {
            QCryptographicHash crypto(QCryptographicHash::Sha256);
            if (crypto.addData(&hFile)) hash = crypto.result().toHex();
            fsize = hFile.size();
            hFile.close();
        }

        // Detection chain with source tracking
        QString threatName;
        QString source;
        threatName = s_db->checkHash(hash);
        if (!threatName.isEmpty()) {
            source = "Database";
        } else {
            QFile file(filePath);
            if (file.open(QIODevice::ReadOnly)) {
                QByteArray content;
                if (fsize <= 10LL * 1024 * 1024) {
                    content = file.read(fsize);
                } else {
                    content = file.read(2 * 1024 * 1024);
                    file.seek(fsize - 1024 * 1024);
                    content += file.read(1024 * 1024);
                }
                threatName = s_db->checkContent(content);
                if (!threatName.isEmpty()) {
                    source = "Database";
                } else {
                    threatName = s_scanner->runHeuristics(filePath, content);
                    if (!threatName.isEmpty()) source = "Heuristics";
                }
                file.close();
            }
        }

        QJsonObject response;
        response["command"] = "scan_result";
        response["filePath"] = filePath;
        response["hash"] = hash;
        response["fileSize"] = static_cast<double>(fsize);
        response["threatDetected"] = !threatName.isEmpty();
        if (!threatName.isEmpty()) {
            response["threatName"] = threatName;
            response["source"] = source;
        }
        if (message.contains("downloadId"))
            response["downloadId"] = message["downloadId"];
        sendMessage(response);

        // Notify running GUI via IPC
        QLocalSocket ipc;
        ipc.connectToServer("entropy-av-ipc");
        if (ipc.waitForConnected(300)) {
          QByteArray ipcMsg = QString("scan:%1").arg(filePath).toUtf8();
          ipc.write(ipcMsg);
          ipc.waitForBytesWritten(500);
          ipc.disconnectFromServer();
        }

        return;
    }

    // ── check_url: analizar una URL sospechosa ────────────────────────────────
    if (command == "check_url") {
        QString url = message["url"].toString();

        // Check against local URL reputation DB
        static QSqlDatabase urlDb = QSqlDatabase::addDatabase(
            "QSQLITE", "nmh_url_cache");
        static bool dbOpened = false;
        if (!dbOpened) {
            QString dbPath = QStandardPaths::writableLocation(
                                 QStandardPaths::AppDataLocation) +
                             "/db/entropy_cloud.db";
            urlDb.setDatabaseName(dbPath);
            dbOpened = urlDb.open();
        }

        bool dbThreat = false;
        QString dbThreatName;
        if (dbOpened) {
            QString urlHash = QString(QCryptographicHash::hash(
                url.toUtf8(), QCryptographicHash::Sha256).toHex());
            QSqlQuery q(urlDb);
            q.prepare("SELECT threat_name FROM url_reputation WHERE url_hash = ?");
            q.addBindValue(urlHash);
            if (q.exec() && q.next()) {
                dbThreat = true;
                dbThreatName = q.value(0).toString();
            }
        }

        // Heuristic: extract filename from URL and check extension
        QString path = QUrl(url).path();
        bool heuristicSuspicious = false;
        QStringList dangerousExts = {".exe",".msi",".bat",".cmd",".ps1",".vbs",
                                     ".js",".jar",".scr",".pif",".hta",".com"};
        for (const auto &ext : dangerousExts) {
            if (path.toLower().endsWith(ext)) { heuristicSuspicious = true; break; }
        }

        QJsonObject response;
        response["command"] = "url_result";
        response["url"] = url;
        response["threatDetected"] = dbThreat || heuristicSuspicious;
        if (dbThreat) {
            response["threatName"] = dbThreatName;
            response["source"] = "URL Reputation DB";
        } else if (heuristicSuspicious) {
            response["threatName"] = "Suspicious executable URL";
            response["source"] = "Heuristic";
        }
        sendMessage(response);
        return;
    }

    // ── check_phishing: analizar texto de un correo ───────────────────────────
    if (command == "check_phishing") {
        // Log and acknowledge — heuristics happen in JS; C++ can do deeper checks
        QJsonObject response;
        response["command"] = "phishing_result";
        response["subject"] = message["subject"].toString();
        response["threatDetected"] = true;   // JS already confirmed phishing
        response["threatName"] = "Email Phishing Pattern";
        response["type"] = "phishing";
        sendMessage(response);
        return;
    }

    // ── log_suspicious_attachment: registro ──────────────────────────────────
    if (command == "log_suspicious_attachment") {
        QJsonObject response;
        response["command"] = "attachment_logged";
        response["filename"] = message["filename"].toString();
        response["threatDetected"] = false;
        sendMessage(response);
        return;
    }
}


int NativeMessagingHost::run() {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif

    while (std::cin.good()) {
        QJsonObject message = readMessage();
        if (!message.isEmpty()) {
            handleMessage(message);
        } else {
            break; // EOF or error
        }
    }
    return 0;
}
