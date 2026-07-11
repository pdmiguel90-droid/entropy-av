// SPDX-License-Identifier: GPL-3.0-or-later

#include "NativeMessagingHost.hpp"
#include "Scanner.hpp"
#include "SignatureDatabase.hpp"
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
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

        // --- centralized URL threat patterns (moved from Firefox background.js) ---
        static const QStringList urlThreatPatterns = {
            "phish", "malware", "exploit", "hack"
        };

        // --- dangerous extensions (single source of truth) ---
        static const QStringList dangerousExts = {
            ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs",
            ".js", ".jar", ".scr", ".pif", ".hta", ".com"
        };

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

        bool threatDetected = false;
        QString threatName;
        QString source;
        QStringList reasons;

        // Phase 1: URL reputation DB
        if (dbOpened) {
            QString urlHash = QString(QCryptographicHash::hash(
                url.toUtf8(), QCryptographicHash::Sha256).toHex());
            QSqlQuery q(urlDb);
            q.prepare("SELECT threat_name FROM url_reputation WHERE url_hash = ?");
            q.addBindValue(urlHash);
            if (q.exec() && q.next()) {
                threatDetected = true;
                threatName = q.value(0).toString();
                source = "URL Reputation DB";
                reasons << "Known malicious URL in database";
            }
        }

        // Phase 2: URL keyword patterns
        if (!threatDetected) {
            QString urlLower = url.toLower();
            for (const auto &pat : urlThreatPatterns) {
                if (urlLower.contains(pat)) {
                    threatDetected = true;
                    threatName = QString("Suspicious URL pattern: '%1'").arg(pat);
                    source = "Heuristic";
                    reasons << QString("URL contains '%1' pattern").arg(pat);
                    break;
                }
            }
        }

        // Phase 3: File extension in URL path
        if (!threatDetected) {
            QString path = QUrl(url).path().toLower();
            for (const auto &ext : dangerousExts) {
                if (path.endsWith(ext)) {
                    threatDetected = true;
                    threatName = "Suspicious executable URL";
                    source = "Heuristic";
                    reasons << QString("URL points to dangerous file type '%1'").arg(ext);
                    break;
                }
            }
        }

        QJsonObject response;
        response["command"] = "url_result";
        response["url"] = url;
        response["threatDetected"] = threatDetected;
        if (threatDetected) {
            response["threatName"] = threatName;
            response["source"] = source;
            response["reasons"] = QJsonArray::fromStringList(reasons);
        }
        sendMessage(response);
        return;
    }

    // ── check_phishing / check_email: analizar contenido de correo ────────────
    if (command == "check_phishing" || command == "check_email") {
        QString subject = message["subject"].toString();
        QString from = message["from"].toString();
        QString body = message["body"].toString();
        QString snippet = message["snippet"].toString();
        QString text = body.isEmpty() ? snippet : body;

        // --- centralized phishing indicators (moved from Thunderbird background.js) ---
        static const QVector<QPair<QRegularExpression, QString>> phishingIndicators = {
            { QRegularExpression("verify\\s+your\\s+account",    QRegularExpression::CaseInsensitiveOption), "Account verification request" },
            { QRegularExpression("click\\s+here\\s+to\\s+confirm", QRegularExpression::CaseInsensitiveOption), "Suspicious confirmation link" },
            { QRegularExpression("suspend(ed)?\\s+account",     QRegularExpression::CaseInsensitiveOption), "Account suspension threat" },
            { QRegularExpression("urgent.*action\\s+required",  QRegularExpression::CaseInsensitiveOption), "Urgency pressure tactic" },
            { QRegularExpression("your\\s+password\\s+has\\s+expired", QRegularExpression::CaseInsensitiveOption), "Password expiration scam" },
            { QRegularExpression("login\\s+attempt\\s+from\\s+unknown", QRegularExpression::CaseInsensitiveOption), "Unknown login alert" },
            { QRegularExpression("congratulations.*won",        QRegularExpression::CaseInsensitiveOption), "Fake prize/lottery" },
            { QRegularExpression("nigeria",                     QRegularExpression::CaseInsensitiveOption), "419 advance-fee scam" },
            { QRegularExpression("western\\s+union",            QRegularExpression::CaseInsensitiveOption), "Wire transfer request" },
            { QRegularExpression("bank.*verify|verify.*bank",   QRegularExpression::CaseInsensitiveOption), "Bank verification phishing" },
            { QRegularExpression("social\\s+security|ssn",      QRegularExpression::CaseInsensitiveOption), "SSN harvesting attempt" },
            { QRegularExpression("irs|tax\\s+refund|unclaimed.*refund", QRegularExpression::CaseInsensitiveOption), "Tax fraud phishing" }
        };

        int score = 0;
        QStringList matchedIndicators;

        // --- dangerous extensions (single source) ---
        static const QStringList attachExts = {
            ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs",
            ".js", ".jar", ".scr", ".pif", ".hta", ".com"
        };

        // Analyze body/snippet
        for (const auto &ind : phishingIndicators) {
            if (ind.first.match(text).hasMatch() || ind.first.match(subject).hasMatch()) {
                score += 15;
                matchedIndicators << ind.second;
            }
        }

        // Sender domain mismatch heuristic
        if (!from.isEmpty()) {
            static const QRegularExpression domainRe("@([^@]+)$");
            auto m = domainRe.match(from);
            if (m.hasMatch()) {
                QString domain = m.captured(1).toLower();
                if (domain.contains("gmail") || domain.contains("yahoo") ||
                    domain.contains("outlook") || domain.contains("hotmail")) {
                    // Personal email sending official-looking messages — common in phishing
                    if (matchedIndicators.size() > 0)
                        score += 10;
                }
            }
        }

        // Analyze attachments (if provided in check_email)
        QJsonArray suspiciousAttachments;
        QJsonArray attachments = message["attachments"].toArray();
        for (const auto &att : attachments) {
            QString filename = att.toString().toLower();
            for (const auto &ext : attachExts) {
                if (filename.endsWith(ext)) {
                    suspiciousAttachments.append(att.toString());
                    score += 20;
                    matchedIndicators << QString("Dangerous attachment: %1").arg(filename);
                    break;
                }
            }
        }

        bool threatDetected = score >= 15;
        QJsonObject response;
        response["command"] = "phishing_result";
        response["subject"] = subject;
        response["threatDetected"] = threatDetected;
        response["confidence"] = qMin(score, 100);
        response["reasons"] = QJsonArray::fromStringList(matchedIndicators);
        if (threatDetected) {
            response["threatName"] = QString("Phishing (confidence: %1%)").arg(qMin(score, 100));
            if (!suspiciousAttachments.isEmpty())
                response["suspiciousAttachments"] = suspiciousAttachments;
        }
        sendMessage(response);
        return;
    }

    // ── check_attachment: analizar nombre de archivo adjunto ──────────────────
    if (command == "check_attachment") {
        static const QStringList attachExts = {
            ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs",
            ".js", ".jar", ".scr", ".pif", ".hta", ".com"
        };

        QString filename = message["filename"].toString().toLower();
        bool threatDetected = false;
        QString matchedExt;
        for (const auto &ext : attachExts) {
            if (filename.endsWith(ext)) {
                threatDetected = true;
                matchedExt = ext;
                break;
            }
        }

        QJsonObject response;
        response["command"] = "attachment_result";
        response["filename"] = message["filename"].toString();
        response["threatDetected"] = threatDetected;
        if (threatDetected) {
            response["threatName"] = QString("Dangerous file type: %1").arg(matchedExt);
            response["source"] = "Heuristic";
        }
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
