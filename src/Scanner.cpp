// SPDX-License-Identifier: GPL-3.0-or-later

#include "Scanner.hpp"
#include "CloudScanner.hpp"
#include "CloudSignatureManager.hpp"
#include "ProcessKnowledgeBase.hpp"
#include "SettingsManager.hpp"
#include "WhitelistManager.hpp"
#include <QCryptographicHash>
#include <QDebug>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QTimer>
#include <QCoreApplication>

Scanner::Scanner(SignatureDatabase &db, QObject *parent)
    : QObject(parent), db(db) {
  connect(&CloudScanner::instance(), &CloudScanner::cloudThreatFound, this,
          &Scanner::onCloudThreatFound);
#ifdef Q_OS_WIN
  m_hostOS = TargetOS::Windows;
#elif defined(Q_OS_MACOS)
  m_hostOS = TargetOS::macOS;
#else
  m_hostOS = TargetOS::Linux;
#endif
}

#include "HeuristicLearner.hpp"
#include <QDir>
#include <QMimeDatabase>
#include <QMimeType>
#include <QThread>
#include <cmath>

void Scanner::scanPath(const QString &path, bool recursive) {
  if (m_isRunning.exchange(true))
    return;
  m_abortRequested = false;
  m_totalFiles = 0;
  m_threatsFound = 0;
  emit scanStarted(path);

  // Handle single file scan directly
  QFileInfo fi(path);
  if (fi.isFile()) {
    scanFileInternal(path, path);
    emit scanComplete(m_totalFiles, m_threatsFound);
    m_isRunning = false;
    emit scanFinished();
    return;
  }

  QDirIterator::IteratorFlags flags = QDirIterator::NoIteratorFlags;
  if (recursive) {
    flags = QDirIterator::Subdirectories;
  }

  QDirIterator it(path, QDir::Files | QDir::NoDotAndDotDot | QDir::Hidden,
                  flags);

  while (it.hasNext()) {
    if (m_abortRequested) {
      qDebug() << "Scan aborted by user.";
      emit scanCancelled();
      m_isRunning = false;
      emit scanFinished();
      return;
    }
    while (m_paused && !m_abortRequested) {
      QThread::msleep(100);
    }
    if (m_abortRequested) {
      emit scanCancelled();
      m_isRunning = false;
      emit scanFinished();
      return;
    }
    QString filePath = it.next();
    scanFileInternal(filePath, filePath);
  }

  emit scanComplete(m_totalFiles, m_threatsFound);
  m_isRunning = false;
  emit scanFinished();
}

void Scanner::scanAllProcesses() {
  if (m_isRunning.exchange(true))
    return;
  m_abortRequested = false;
  m_totalFiles = 0;
  m_threatsFound = 0;
  emit scanStarted("Process Scan");

  QDir procDir("/proc");
  QStringList entries =
      procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
  for (const QString &name : entries) {
    if (m_abortRequested)
      break;
    bool ok;
    int pid = name.toInt(&ok);
    if (ok) {
      QString exePath = QString("/proc/%1/exe").arg(pid);
      QFileInfo info(exePath);
      if (info.exists() && info.isSymLink()) {
        QString target = info.symLinkTarget();
        scanProcess(pid, target);
        m_totalFiles++;
        emit progress(m_totalFiles, m_threatsFound);
      }
    }
  }

  emit scanComplete(m_totalFiles, m_threatsFound);
  m_isRunning = false;
  emit scanFinished();
}

void Scanner::scanProcess(int pid, const QString &path) {
  if (path.isEmpty())
    return;

  // Process scanning is high-priority and independent of recursive scans
  if (WhitelistManager::instance().isWhitelisted(path)) {
    return;
  }

  QFile file(path);
  if (!file.open(QIODevice::ReadOnly))
    return;
  QByteArray content = readScanContent(file);
  file.close();

  QString hash = calculateFileHash(path);
  if (hash.isEmpty())
    return;

  // 0. Check Process Knowledge Base (Trusted List by hash)
  if (ProcessKnowledgeBase::instance().isTrusted(hash)) {
    qDebug() << "Process is trusted by hash:" << path;
    emit processScanned(pid, path, true);
    return;
  }

  // 0b. Check if it's a known trusted process (by path/name)
  if (ProcessKnowledgeBase::instance().isTrustedProcess(path)) {
    qDebug() << "Process is in trusted whitelist:" << path;
    emit processScanned(pid, path, true);
    return;
  }

  QString virusName = db.checkHash(hash);
  QString source = "Database";

  if (virusName.isEmpty()) {
    virusName = db.checkContent(content);
  }

  // 1. Check Cloud Cache (EntropyCloud)
  if (virusName.isEmpty()) {
    if (CloudSignatureManager::instance().isMalicious(hash)) {
      virusName = CloudSignatureManager::instance().getThreatName(hash);
      source = "EntropyCloud";
    }
  }

  if (virusName.isEmpty() &&
      SettingsManager::instance().getHeuristicEnabled()) {
    virusName = runHeuristics(path, content);
    source = "Heuristics";
  }

  // Cross-platform degradation
  if (!virusName.isEmpty()) {
    degradeCrossPlatformThreat(virusName, path);
  }

  if (!virusName.isEmpty()) {
    QString displayVirusName = classifyVirus(virusName);

    // Verify online before reporting as threat (if VirusTotal API is
    // configured) — defer to ProcessKnowledgeBase's thread for Qt network safety
    if (SettingsManager::instance().getCloudEnabled() &&
        !ProcessKnowledgeBase::instance().isTrusted(hash)) {
      QString h = hash, p = path;
      QTimer::singleShot(0, &ProcessKnowledgeBase::instance(), [h, p]() {
        ProcessKnowledgeBase::instance().checkOnline(h, p);
      });
    }

    qWarning() << "🔥 Process Threat Detected!" << pid << path
               << displayVirusName;
    emit processThreatFound(pid, path, displayVirusName);
    emit processScanned(pid, path, false, displayVirusName);

    // Triangulate hash against MB + CIRCL + VT for confidence
    // Defer to CloudSignatureManager's thread for Qt network safety
    if (!hash.isEmpty()) {
      QString h = hash, p = path;
      int pidCopy = pid;
      QTimer::singleShot(0, &CloudSignatureManager::instance(), [h, p, pidCopy]() {
        CloudSignatureManager::instance().triangulateHash(h, p, pidCopy);
      });
    }
  } else if (SettingsManager::instance().getCloudEnabled()) {
    CloudScanner::instance().checkCacheOnly(hash, path, pid);
    emit processScanned(pid, path, true);
  } else {
  }
}

void Scanner::onCloudThreatFound(const QString &filePath,
                                 const QString &threatName,
                                 const QString &source, int pid) {
  QString hash = calculateFileHash(filePath);

  // Cache malicious hash for offline future scans
  if (!hash.isEmpty()) {
    CloudSignatureManager::instance().addMaliciousHash(hash, threatName);
  }

  QString label = QString("%1 (%2)").arg(threatName).arg(source);

  if (pid > 0) {
    emit processThreatFound(pid, filePath, label);
    emit processScanned(pid, filePath, false, threatName);
  } else {
    if (m_isRunning) {
      m_threatsFound++;
      emit virusFound(filePath, threatName, source);
    }
    emit cloudResultReady(filePath, threatName, source);
  }
}

void Scanner::scanFileInternal(const QString &filePath,
                               const QString &displayPath) {
  if (m_abortRequested)
    return;

  if (WhitelistManager::instance().isWhitelisted(filePath)) {
    qDebug() << "Skipping whitelisted file:" << filePath;
    return;
  }

  emit fileScanned(displayPath);
  m_totalFiles++;

  QString virusName;
  QString source;
  QString hash = calculateFileHash(filePath);

  // 0. HeuristicLearner fast path — known verdict from past user feedback
  if (virusName.isEmpty()) {
    auto hv = HeuristicLearner::instance().hashVerdict(hash);
    if (hv == HeuristicLearner::KnownMalicious) {
      virusName = "Heuristic.Learned.Malicious";
      source = "HeuristicLearning";
    } else if (hv == HeuristicLearner::KnownClean) {
      emit progress(m_totalFiles, m_threatsFound);
      return;
    }
  }

  // 1. Local Database Scan
  if (virusName.isEmpty() &&
      SettingsManager::instance().getLocalScanEnabled()) {
    virusName = db.checkHash(hash);
    if (!virusName.isEmpty()) {
      source = "Database";
    }
    if (virusName.isEmpty()) {
      QFile file(filePath);
      if (file.open(QIODevice::ReadOnly)) {
        QByteArray content = readScanContent(file);
        if (!content.isEmpty())
          virusName = db.checkContent(content);
        if (!virusName.isEmpty()) {
          source = "Database";
        }
        file.close();
      }
    }
  }

  // 1b. CloudSignatureManager (MalwareBazaar feed + EntropyCloud cache)
  if (virusName.isEmpty() &&
      CloudSignatureManager::instance().isMalicious(hash)) {
    virusName = CloudSignatureManager::instance().getThreatName(hash);
    source = "CloudFeed";
  }

  // 2. Heuristic Analysis
  HeuristicLearner::Features features;
  int heuristicScore = 0;

  if (virusName.isEmpty()) {
    QFile file(filePath);
    if (file.open(QIODevice::ReadOnly)) {
      QByteArray content = readScanContent(file);
      bool heuristicsEnabled = SettingsManager::instance().getHeuristicEnabled();

      if (heuristicsEnabled) {
        // Run heuristics and capture features
        QFileInfo fi(filePath);
        QString path = fi.absoluteFilePath();
        TargetOS targetOS = detectTargetOS(path, content);
        HeuristicResult hr = calculateRiskScore(path, content, targetOS);

        heuristicScore = hr.riskScore;

        // Apply sensitivity threshold (same as runHeuristics)
        QString sensitivity = SettingsManager::instance()
                                  .getValue("heuristicSensitivity", "medium")
                                  .toString();
        int threshold = 50;
        if (sensitivity == "high")
          threshold = 30;
        else if (sensitivity == "low")
          threshold = 70;

        if (hr.riskScore >= threshold && !hr.threatName.isEmpty())
          virusName = QString("%1 (Score: %2)")
                         .arg(hr.threatName)
                         .arg(hr.riskScore);

        // Extract binary features from heuristic result
        for (const auto &reason : hr.reasons) {
          if (reason.contains("tmp", Qt::CaseInsensitive) ||
              reason.contains("temporary", Qt::CaseInsensitive))
            features.inTempDir = true;
          if (reason.contains("removable", Qt::CaseInsensitive) ||
              reason.contains("media", Qt::CaseInsensitive) ||
              reason.contains("USB", Qt::CaseInsensitive))
            features.inRemovableMedia = true;
          if (reason.contains("home", Qt::CaseInsensitive) ||
              reason.contains("user", Qt::CaseInsensitive))
            features.inUserHome = true;
          if (reason.contains("system", Qt::CaseInsensitive) ||
              reason.contains("trusted", Qt::CaseInsensitive))
            features.inSystemPath = true;
          if (reason.contains("executable", Qt::CaseInsensitive) ||
              reason.contains("binary", Qt::CaseInsensitive) ||
              reason.contains("ELF", Qt::CaseInsensitive) ||
              reason.contains("PE", Qt::CaseInsensitive) ||
              reason.contains("Mach-O", Qt::CaseInsensitive))
            features.isExecutable = true;
          if (reason.contains("disguised", Qt::CaseInsensitive) ||
              reason.contains("extension", Qt::CaseInsensitive))
            features.isDisguisedExecutable = true;
          if (reason.contains("packed", Qt::CaseInsensitive) ||
              reason.contains("UPX", Qt::CaseInsensitive) ||
              reason.contains("ASPack", Qt::CaseInsensitive))
            features.isPacked = true;
          if (reason.contains("entropy", Qt::CaseInsensitive) ||
              reason.contains("suspicious", Qt::CaseInsensitive))
            features.hasHighEntropy = true;
          if (reason.contains("destructive", Qt::CaseInsensitive) ||
              reason.contains("rm -rf", Qt::CaseInsensitive) ||
              reason.contains("fork bomb", Qt::CaseInsensitive))
            features.isDestructive = true;
          if (reason.contains("download", Qt::CaseInsensitive) ||
              reason.contains("wget", Qt::CaseInsensitive) ||
              reason.contains("curl", Qt::CaseInsensitive))
            features.hasDownloadAndExec = true;
          if (reason.contains("persistence", Qt::CaseInsensitive) ||
              reason.contains("bashrc", Qt::CaseInsensitive) ||
              reason.contains("crontab", Qt::CaseInsensitive) ||
              reason.contains("launchagent", Qt::CaseInsensitive))
            features.hasPersistence = true;
          if (reason.contains("privilege", Qt::CaseInsensitive) ||
              reason.contains("sudo", Qt::CaseInsensitive) ||
              reason.contains("escalation", Qt::CaseInsensitive))
            features.hasPrivilegeEscalation = true;
          if (reason.contains("obfuscated", Qt::CaseInsensitive) ||
              reason.contains("encoded", Qt::CaseInsensitive) ||
              reason.contains("base64", Qt::CaseInsensitive))
            features.isObfuscated = true;
          if (reason.contains("socket", Qt::CaseInsensitive) ||
              reason.contains("network", Qt::CaseInsensitive) ||
              reason.contains("http", Qt::CaseInsensitive))
            features.hasNetworkSocket = true;
        }
        features.heuristicAboveScore40 = (heuristicScore >= 40);

        // Bayesian prediction
        double bayesProb = HeuristicLearner::instance().predict(features);
        if (bayesProb > 0.7 && virusName.isEmpty()) {
          virusName = QString("Heuristic.Learned.Suspicious");
          source = "HeuristicLearning";
        } else if (bayesProb > 0.5 && !virusName.isEmpty()) {
          source = "Heuristics+Learning";
        }

        // Record scan with features for future training
        HeuristicLearner::instance().recordScan(hash, filePath, features,
                                                 heuristicScore);
      }

      if (virusName.isEmpty() &&
          SettingsManager::instance().getCloudEnabled()) {
        CloudScanner::instance().checkCacheOnly(hash, displayPath);
      }

      if (isArchive(filePath)) {
        scanArchive(filePath, displayPath);
      }

      file.close();
    }
  }

  // 3. Cross-platform threat degradation
  if (!virusName.isEmpty()) {
    degradeCrossPlatformThreat(virusName, filePath);
  }

  if (!virusName.isEmpty()) {
    QString displayVirusName = classifyVirus(virusName);
    if (virusName.startsWith("Heuristic.")) {
      emit heuristicThreatFound(displayPath, displayVirusName, source);
    } else {
      m_threatsFound++;
      emit virusFound(displayPath, displayVirusName, source);
    }

    // Triangulate hash against MB + CIRCL + VT for confidence
    // Defer to CloudSignatureManager's thread for Qt network safety
    if (!hash.isEmpty()) {
      QString h = hash, fp = filePath;
      QTimer::singleShot(0, &CloudSignatureManager::instance(), [h, fp]() {
        CloudSignatureManager::instance().triangulateHash(h, fp);
      });
    }
  }

  emit progress(m_totalFiles, m_threatsFound);
}

void Scanner::stop() {
  if (m_isRunning) {
    m_abortRequested = true;
  }
}

void Scanner::pause() {
  m_paused = true;
}

void Scanner::resume() {
  m_paused = false;
}

// ============================================================================
// TARGET OS DETECTION
// ============================================================================
TargetOS Scanner::detectTargetOS(const QString &filePath,
                                 const QByteArray &content) {
  // Check magic bytes first (most reliable)
  if (content.size() >= 4) {
    // ELF (Linux/Unix)
    if (content.startsWith("\x7FELF")) {
      return TargetOS::Linux;
    }
    // MZ (Windows PE)
    if (content.startsWith("\x4D\x5A")) {
      return TargetOS::Windows;
    }
    // Mach-O (macOS) - 32-bit and 64-bit
    if (content.startsWith("\xCA\xFE\xBA\xBE") ||
        content.startsWith("\xCF\xFA\xED\xFE") ||
        content.startsWith("\xCE\xFA\xED\xFE") ||
        content.startsWith("\xFE\xED\xFA\xCF")) {
      return TargetOS::macOS;
    }
  }

  // Check extension context
  QFileInfo fi(filePath);
  QString ext = fi.suffix().toLower();

  // Windows-specific extensions on non-Windows = suspicious
  if (ext == "exe" || ext == "dll" || ext == "msi" || ext == "bat" ||
      ext == "cmd") {
    return TargetOS::Windows;
  }

  // Linux-specific
  if (ext == "so" || ext == "deb" || ext == "rpm" || ext == "AppImage") {
    return TargetOS::Linux;
  }

  // macOS-specific
  if (ext == "dmg" || ext == "pkg" || filePath.endsWith(".app/")) {
    return TargetOS::macOS;
  }

  // Scripts - check shebang
  if (content.startsWith("#!")) {
    QString firstLine = content.left(100).toLower();
    if (firstLine.contains("/bin/bash") || firstLine.contains("/bin/sh") ||
        firstLine.contains("/usr/bin/env bash") ||
        firstLine.contains("/usr/bin/python")) {
      return TargetOS::Linux;
    }
    if (firstLine.contains("/bin/zsh")) {
      return TargetOS::macOS;
    }
  }

  return TargetOS::Unknown;
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================
bool Scanner::isInSystemPath(const QString &filePath) {
  return filePath.startsWith("/usr/bin/") || filePath.startsWith("/usr/lib/") ||
         filePath.startsWith("/usr/sbin/") || filePath.startsWith("/bin/") ||
         filePath.startsWith("/sbin/") || filePath.startsWith("/lib/") ||
         filePath.startsWith("/lib64/") || filePath.startsWith("/opt/") ||
         filePath.startsWith("/Applications/") ||
         filePath.startsWith("/System/");
}

bool Scanner::isInRemovablePath(const QString &filePath) {
  return filePath.startsWith("/media/") || filePath.startsWith("/mnt/") ||
         filePath.startsWith("/run/media/") || filePath.startsWith("/Volumes/");
}

bool Scanner::isObfuscated(const QByteArray &content) {
  // Check for base64 encoding patterns
  if (content.contains("base64") &&
      (content.contains("decode") || content.contains("-d"))) {
    return true;
  }

  // Check for eval usage
  if (content.contains("eval(") || content.contains("eval $(") ||
      content.contains("eval \"")) {
    return true;
  }

  // Check for dynamic command execution
  if (content.contains("$(curl") || content.contains("$(wget") ||
      content.contains("`curl") || content.contains("`wget")) {
    return true;
  }

  // Check for hex/octal encoding
  if (content.contains("\\x") && content.contains("echo")) {
    return true;
  }

  // Check for string concatenation obfuscation
  if (content.contains("${") && content.contains(":") &&
      content.contains("}")) {
    int count = content.count("${");
    if (count > 5) { // Excessive variable usage = possible obfuscation
      return true;
    }
  }

  return false;
}

// ============================================================================
// LINUX-SPECIFIC HEURISTICS
// ============================================================================
HeuristicResult Scanner::runLinuxHeuristics(const QString &filePath,
                                            const QByteArray &content) {
  HeuristicResult result;
  QFileInfo fi(filePath);

  // A. Suspicious Bash/Shell Scripts
  if (content.startsWith("#!/bin/bash") || content.startsWith("#!/bin/sh") ||
      content.startsWith("#!/usr/bin/env bash") ||
      content.startsWith("#!/usr/bin/env sh")) {

    // Destructive commands
    if (content.contains("rm -rf /") || content.contains("rm -rf /*") ||
        content.contains(":(){ :|:& };:") || // Fork bomb
        content.contains("dd if=/dev/zero")) {
      result.riskScore += 50;
      result.reasons << "Destructive command detected";
    }

    // Download and execute patterns
    if ((content.contains("wget") || content.contains("curl")) &&
            (content.contains("|") && content.contains("sh")) ||
        (content.contains("chmod +x") && content.contains("./"))) {
      result.riskScore += 40;
      result.reasons << "Download and execute pattern";
    }

    // Persistence mechanisms
    if (content.contains(".bashrc") || content.contains(".profile") ||
        content.contains(".bash_profile") || content.contains("crontab")) {
      result.riskScore += 25;
      result.reasons << "Suspicious persistence mechanism";
    }

    // Privilege escalation
    if (content.contains("sudo") &&
        (content.contains("NOPASSWD") || content.contains("visudo") ||
         content.contains("/etc/sudoers"))) {
      result.riskScore += 35;
      result.reasons << "Privilege escalation attempt";
    }

    // Obfuscation
    if (isObfuscated(content)) {
      result.riskScore += 30;
      result.reasons << "Obfuscated script";
    }
  }

  // B. ELF Binaries in Suspicious Locations
  if (content.startsWith("\x7FELF")) {
    bool suspiciousLocation =
        filePath.startsWith("/tmp/") || filePath.startsWith("/var/tmp/") ||
        filePath.startsWith("/dev/shm/") ||
        (filePath.startsWith("/home/") && !isInSystemPath(filePath)) ||
        isInRemovablePath(filePath);

    if (suspiciousLocation) {
      result.riskScore += 35;
      result.reasons << "ELF binary in suspicious location";
    }

    // Check for UPX packing (common in malware but also legitimate)
    if (content.contains("UPX!")) {
      result.riskScore += 20;
      result.reasons << "UPX packed executable";
    }
  }

  // C. Python/Perl/Ruby Scripts with Suspicious Patterns
  if (content.startsWith("#!/usr/bin/python") ||
      content.startsWith("#!/usr/bin/perl") ||
      content.startsWith("#!/usr/bin/ruby")) {

    if (content.contains("os.system") || content.contains("subprocess.call") ||
        content.contains("exec(") || content.contains("eval(")) {
      result.riskScore += 25;
      result.reasons << "Dynamic code execution";
    }

    if (content.contains("socket") && content.contains("connect")) {
      result.riskScore += 20;
      result.reasons << "Network socket usage";
    }
  }

  // D. Systemd/Init Scripts
  if (filePath.contains("systemd") || filePath.contains(".service") ||
      filePath.contains("init.d")) {
    if (content.contains("/tmp/") || content.contains("wget") ||
        content.contains("curl")) {
      result.riskScore += 40;
      result.reasons << "Suspicious systemd/init script";
    }
  }

  // E. Cron Jobs
  if (filePath.contains("cron") || filePath.contains("crontab")) {
    if (content.contains("/tmp/") || content.contains("wget") ||
        content.contains("curl") || content.contains("nc ")) {
      result.riskScore += 45;
      result.reasons << "Suspicious cron job";
    }
  }

  // Generate threat name based on risk score
  if (result.riskScore >= 50) {
    result.threatName = "Heuristic.Linux.HighRisk";
  } else if (result.riskScore >= 30) {
    result.threatName = "Heuristic.Linux.MediumRisk";
  } else if (result.riskScore >= 20) {
    result.threatName = "Heuristic.Linux.LowRisk";
  }

  return result;
}

// ============================================================================
// MACOS-SPECIFIC HEURISTICS
// ============================================================================
HeuristicResult Scanner::runMacOSHeuristics(const QString &filePath,
                                            const QByteArray &content) {
  HeuristicResult result;

  // A. App Bundle Analysis
  if (filePath.endsWith(".app/Contents/MacOS/") || filePath.contains(".app/")) {
    QFileInfo fi(filePath);
    QString appName = filePath.section(".app/", 0, 0).section("/", -1);
    QString binaryName = fi.fileName();

    // Binary name doesn't match app name
    if (!appName.isEmpty() && !binaryName.isEmpty() && appName != binaryName) {
      result.riskScore += 30;
      result.reasons << "App bundle binary name mismatch";
    }
  }

  // B. AppleScript/JavaScript for Automation
  if (content.contains("osascript") || content.contains("NSAppleScript") ||
      content.contains("do shell script") ||
      content.contains("tell application")) {

    if (content.contains("sudo") || content.contains("password") ||
        content.contains("security") || content.contains("keychain")) {
      result.riskScore += 40;
      result.reasons << "Suspicious AppleScript automation";
    }

    if (content.contains("curl") || content.contains("wget") ||
        content.contains("download")) {
      result.riskScore += 35;
      result.reasons << "AppleScript download attempt";
    }
  }

  // C. LaunchAgents/LaunchDaemons
  if (filePath.contains("LaunchAgents") || filePath.contains("LaunchDaemons")) {
    if (content.contains("RunAtLoad") && content.contains("/tmp/")) {
      result.riskScore += 45;
      result.reasons << "Suspicious launch agent with temp path";
    }

    if (content.contains("ProgramArguments") &&
        (content.contains("curl") || content.contains("wget"))) {
      result.riskScore += 40;
      result.reasons << "Suspicious launch agent with network";
    }
  }

  // D. Mach-O Binaries
  if (content.startsWith("\xCA\xFE\xBA\xBE") ||
      content.startsWith("\xCF\xFA\xED\xFE")) {

    if (filePath.startsWith("/tmp/") || filePath.startsWith("/var/tmp/") ||
        isInRemovablePath(filePath)) {
      result.riskScore += 35;
      result.reasons << "Mach-O binary in suspicious location";
    }
  }

  // E. DMG/Installer Analysis
  if (filePath.endsWith(".dmg") || filePath.endsWith(".pkg")) {
    if (isInRemovablePath(filePath) || filePath.startsWith("/Downloads/")) {
      result.riskScore += 15; // Lower score, just informational
      result.reasons << "Installer from external source";
    }
  }

  if (result.riskScore >= 50) {
    result.threatName = "Heuristic.macOS.HighRisk";
  } else if (result.riskScore >= 30) {
    result.threatName = "Heuristic.macOS.MediumRisk";
  } else if (result.riskScore >= 20) {
    result.threatName = "Heuristic.macOS.LowRisk";
  }

  return result;
}

// ============================================================================
// WINDOWS-SPECIFIC HEURISTICS
// ============================================================================
HeuristicResult Scanner::runWindowsHeuristics(const QString &filePath,
                                              const QByteArray &content) {
  HeuristicResult result;
  QFileInfo fi(filePath);
  QString ext = fi.suffix().toLower();

  // A. PE Executables
  if (content.startsWith("\x4D\x5A")) { // MZ header
    // Suspicious locations
    if (filePath.startsWith("C:\\Temp\\") ||
        filePath.startsWith("C:\\Users\\Public\\") ||
        filePath.contains("\\AppData\\Local\\Temp\\")) {
      result.riskScore += 25;
      result.reasons << "PE executable in suspicious location";
    }

    // Check for common packers
    if (content.contains("UPX!")) {
      result.riskScore += 20;
      result.reasons << "UPX packed";
    }
    if (content.contains("ASPack")) {
      result.riskScore += 25;
      result.reasons << "ASPack packed";
    }
  }

  // B. PowerShell Scripts
  if (ext == "ps1" || ext == "psm1" || ext == "psd1" ||
      content.contains("powershell") || content.contains("PowerShell")) {

    if (content.contains("Invoke-Expression") || content.contains("IEX ")) {
      result.riskScore += 40;
      result.reasons << "PowerShell Invoke-Expression";
    }

    if (content.contains("DownloadString") ||
        content.contains("DownloadFile")) {
      result.riskScore += 35;
      result.reasons << "PowerShell download";
    }

    if (content.contains("-EncodedCommand") || content.contains("-enc ")) {
      result.riskScore += 45;
      result.reasons << "Encoded PowerShell command";
    }

    if (content.contains("Bypass") && content.contains("ExecutionPolicy")) {
      result.riskScore += 30;
      result.reasons << "Execution policy bypass";
    }
  }

  // C. Batch Scripts
  if (ext == "bat" || ext == "cmd") {
    if (content.contains("del /Q") || content.contains("erase")) {
      result.riskScore += 25;
      result.reasons << "Destructive batch command";
    }

    if (content.contains("net user") && content.contains("add")) {
      result.riskScore += 35;
      result.reasons << "User account manipulation";
    }

    if (content.contains("reg add") || content.contains("reg delete")) {
      result.riskScore += 30;
      result.reasons << "Registry modification";
    }
  }

  // D. VBScript/JScript
  if (ext == "vbs" || ext == "vbe" || ext == "js" || ext == "jse") {
    if (content.contains("WScript.Shell") || content.contains("Run")) {
      result.riskScore += 30;
      result.reasons << "WScript shell execution";
    }

    if (content.contains("MSXML2.XMLHTTP") ||
        content.contains("WinHttp.WinHttpRequest")) {
      result.riskScore += 35;
      result.reasons << "HTTP request in script";
    }
  }

  // E. Office Macros
  if (ext == "docm" || ext == "xlsm" || ext == "pptm") {
    result.riskScore += 20;
    result.reasons << "Office document with macros";
  }

  if (result.riskScore >= 50) {
    result.threatName = "Heuristic.Windows.HighRisk";
  } else if (result.riskScore >= 30) {
    result.threatName = "Heuristic.Windows.MediumRisk";
  } else if (result.riskScore >= 20) {
    result.threatName = "Heuristic.Windows.LowRisk";
  }

  return result;
}

// ============================================================================
// RISK SCORING SYSTEM
// ============================================================================
HeuristicResult Scanner::calculateRiskScore(const QString &filePath,
                                            const QByteArray &content,
                                            TargetOS targetOS) {
  HeuristicResult result;
  QFileInfo fi(filePath);

  // Base risk factors (apply to all)

  // Location-based risk
  if (filePath.startsWith("/tmp/") || filePath.startsWith("/var/tmp/") ||
      filePath.startsWith("/dev/shm/")) {
    result.riskScore += 15;
    result.reasons << "Temporary directory location";
  }

  if (isInRemovablePath(filePath)) {
    result.riskScore += 20;
    result.reasons << "Removable media location (USB)";
  }

  if (filePath.startsWith("/home/") && !isInSystemPath(filePath)) {
    result.riskScore += 5; // Lower risk for user directories
  }

  // Extension mismatch detection (MIME vs extension)
  QMimeDatabase mimeDb;
  QMimeType actualType = mimeDb.mimeTypeForData(content);
  QString extension = fi.suffix().toLower();
  QString mimeName = actualType.name();

  static const QStringList safeExtensions = {
    "exe", "dll", "so", "bin", "elf", "sh", "py", "js", "jar",
    "bat", "cmd", "vbs", "ps1", "deb", "rpm", "AppImage", "wasm",
    "msi", "scr", "hta", "com"
  };

  static const QStringList disguiseExtensions = {
    "jpg", "jpeg", "png", "gif", "bmp", "webp",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "txt", "rtf", "csv", "xml", "json",
    "mp3", "mp4", "avi", "mkv", "mov", "wav", "flac",
    "zip", "rar", "7z", "tar", "gz"
  };

  bool isBinary = mimeName.contains("executable") ||
                  mimeName.contains("x-sharedlib") ||
                  mimeName.contains("x-object") ||
                  mimeName.contains("x-archive") ||
                  mimeName.contains("x-dosexec") ||
                  mimeName.contains("x-executable") ||
                  mimeName.contains("x-pie-executable");

  bool isScript = mimeName.contains("x-shellscript") ||
                  mimeName.contains("x-python") ||
                  mimeName.contains("x-perl") ||
                  mimeName.contains("x-ruby") ||
                  mimeName.contains("x-php") ||
                  mimeName.contains("x-msdos") ||
                  content.startsWith("#!");

  bool isSafeExtension = safeExtensions.contains(extension);
  bool isDisguised = disguiseExtensions.contains(extension);

  if (isBinary && isDisguised) {
    result.riskScore += 60;
    result.threatName = result.threatName.isEmpty()
        ? "Heuristic.DisguisedExecutable"
        : result.threatName;
    result.reasons << QString("Binary disguised as %1 (MIME: %2)")
                          .arg(extension.isEmpty() ? "no extension" : extension)
                          .arg(mimeName);
  } else if (isScript && isDisguised) {
    result.riskScore += 40;
    result.threatName = result.threatName.isEmpty()
        ? "Heuristic.DisguisedScript"
        : result.threatName;
    result.reasons << QString("Script disguised as %1 (MIME: %2)")
                          .arg(extension.isEmpty() ? "no extension" : extension)
                          .arg(mimeName);
  } else if (!isSafeExtension && !extension.isEmpty() &&
             (isBinary || isScript)) {
    // Unusual extension for executable content — lower score
    result.riskScore += 25;
    result.reasons << QString("Executable content with unusual extension '%1'")
                          .arg(extension);
  }

  // High entropy detection (adaptive threshold)
  double entropy = calculateEntropy(content);
  double entropyThreshold = 7.5;

  // Adjust threshold based on file type
  if (content.startsWith("\x7FELF")) {
    entropyThreshold = 7.4; // ELF can have compressed sections
  } else if (content.startsWith("\x4D\x5A")) {
    entropyThreshold = 7.3; // PE files often packed
  }

  // Only check entropy for files > 1KB (reduce false positives)
  if (content.size() > 1024 && entropy > entropyThreshold) {
    result.riskScore += 25;
    result.reasons
        << QString("High entropy (%1)").arg(QString::number(entropy, 'f', 2));
  }

  // Suspicious jump instructions
  if (content.contains("\xEB\xFE")) { // Infinite loop (JMP $)
    result.riskScore += 20;
    result.reasons << "Infinite loop instruction";
  }

  // Add OS-specific scores
  if (isInRemovablePath(filePath) || targetOS == TargetOS::Unknown) {
    HeuristicResult linuxRes = runLinuxHeuristics(filePath, content);
    HeuristicResult macRes = runMacOSHeuristics(filePath, content);
    HeuristicResult winRes = runWindowsHeuristics(filePath, content);

    int maxRisk = qMax(linuxRes.riskScore, qMax(macRes.riskScore, winRes.riskScore));
    result.riskScore += maxRisk;

    if (linuxRes.riskScore > 0) {
      result.reasons << linuxRes.reasons;
      if (result.threatName.isEmpty() || linuxRes.riskScore == maxRisk) {
        result.threatName = linuxRes.threatName;
      }
    }
    if (macRes.riskScore > 0) {
      result.reasons << macRes.reasons;
      if (result.threatName.isEmpty() || macRes.riskScore == maxRisk) {
        result.threatName = macRes.threatName;
      }
    }
    if (winRes.riskScore > 0) {
      result.reasons << winRes.reasons;
      if (result.threatName.isEmpty() || winRes.riskScore == maxRisk) {
        result.threatName = winRes.threatName;
      }
    }
  } else {
    HeuristicResult osResult;
    if (targetOS == TargetOS::Linux) {
      osResult = runLinuxHeuristics(filePath, content);
    } else if (targetOS == TargetOS::macOS) {
      osResult = runMacOSHeuristics(filePath, content);
    } else if (targetOS == TargetOS::Windows) {
      osResult = runWindowsHeuristics(filePath, content);
    }

    result.riskScore += osResult.riskScore;
    result.reasons << osResult.reasons;

    if (!osResult.threatName.isEmpty()) {
      result.threatName = osResult.threatName;
    }
  }

  // Apply whitelist for system paths (reduce false positives)
  if (isInSystemPath(filePath)) {
    if (result.riskScore < 60) { // Only reduce if not high risk
      result.riskScore -= 20;
    }
  }

  // Cap risk score at 100
  if (result.riskScore > 100) {
    result.riskScore = 100;
  }

  // Generate final threat name based on total score
  if (result.threatName.isEmpty()) {
    if (result.riskScore >= 70) {
      result.threatName = "Heuristic.HighRisk";
    } else if (result.riskScore >= 50) {
      result.threatName = "Heuristic.MediumRisk";
    } else if (result.riskScore >= 30) {
      result.threatName = "Heuristic.LowRisk";
    }
  }

  return result;
}

// ============================================================================
// MAIN HEURISTIC ENGINE
// ============================================================================
QString Scanner::runHeuristics(const QString &filePath,
                               const QByteArray &content) {
  // Detect target OS
  TargetOS targetOS = detectTargetOS(filePath, content);

  // Calculate risk score with all heuristics
  HeuristicResult result = calculateRiskScore(filePath, content, targetOS);

  // Apply sensitivity settings
  QString sensitivity = SettingsManager::instance()
                            .getValue("heuristicSensitivity", "medium")
                            .toString();

  int threshold = 50; // Default (medium)
  if (sensitivity == "high") {
    threshold = 30; // More sensitive
  } else if (sensitivity == "low") {
    threshold = 70; // Less sensitive
  }

  // Return threat name if above threshold
  if (result.riskScore >= threshold && !result.threatName.isEmpty()) {
    return QString("%1 (Score: %2)")
        .arg(result.threatName)
        .arg(result.riskScore);
  }

  return QString();
}

QString Scanner::classifyVirus(const QString &rawName) {
  if (rawName.isEmpty())
    return QString();

  bool isCrossPlatform = rawName.startsWith("(Cross-Platform) ");
  QString stripped = isCrossPlatform ? rawName.mid(18) : rawName;

  QString type = "Unknown";
  if (isCrossPlatform)
    type = "Cross-Platform";
  else if (stripped.startsWith("Win."))
    type = "Trojan";
  else if (stripped.contains("Worm"))
    type = "Worm";
  else if (stripped.contains("Ransom"))
    type = "Ransomware";
  else if (stripped.contains("Spyware"))
    type = "Spyware";
  else if (stripped.startsWith("Heuristic."))
    type = "Heuristic Detection";
  else if (stripped.contains("Cloud"))
    type = "Cloud Intel";

  QString cleanName;
  for (QChar c : stripped) {
    if (c.isPrint())
      cleanName.append(c);
  }

  if (cleanName.isEmpty())
    cleanName = "Unknown.Threat";

  return QString("[%1] %2").arg(type).arg(cleanName);
}

void Scanner::degradeCrossPlatformThreat(QString &virusName,
                                         const QString &filePath) {
  if (virusName.isEmpty())
    return;

  bool showAll = SettingsManager::instance().getShowCrossPlatformThreats();

  // Check 1: Signature name indicates a different platform than host OS
  // ClamAV names follow: Platform.Type.Name (Win.*, Unix.*, OSX.*, etc.)
  TargetOS sigOS = TargetOS::Unknown;
  if (virusName.startsWith("Win.") ||
      virusName.startsWith("Heuristic.Windows"))
    sigOS = TargetOS::Windows;
  else if (virusName.startsWith("OSX.") ||
           virusName.startsWith("MacOS.") ||
           virusName.startsWith("Heuristic.macOS"))
    sigOS = TargetOS::macOS;
  else if (virusName.startsWith("Unix.") ||
           virusName.startsWith("Linux.") ||
           virusName.startsWith("Heuristic.Linux"))
    sigOS = TargetOS::Linux;

  if (sigOS != TargetOS::Unknown && sigOS != m_hostOS) {
    if (!showAll) {
      virusName.clear();
    } else {
      virusName = QString::fromLatin1("(Cross-Platform) ") + virusName;
    }
    return;
  }

  // Check 2: File's own target OS differs from host
  // (catches PE/Mach-O files sitting on Linux even with generic sig names)
  QFile file(filePath);
  if (!file.open(QIODevice::ReadOnly))
    return;
  QByteArray content = readScanContent(file);
  file.close();

  TargetOS fileOS = detectTargetOS(filePath, content);

  if (fileOS == TargetOS::Unknown || fileOS == m_hostOS)
    return;

  if (!showAll) {
    virusName.clear();
  } else {
    virusName = QString::fromLatin1("(Cross-Platform) ") + virusName;
  }
}

#include <QProcess>
#include <QTemporaryDir>

bool Scanner::isArchive(const QString &filePath) {
  QString ext = QFileInfo(filePath).suffix().toLower();
  return (ext == "zip" || ext == "tar" || ext == "gz" || ext == "7z" ||
          ext == "rar" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
          ext == "iso");
}

void Scanner::scanArchive(const QString &filePath, const QString &displayPath) {
  if (m_abortRequested)
    return;

  qDebug() << "[DEEP SCAN] Analyzing internal structure of archive:"
           << filePath;

  QTemporaryDir tempDir;
  if (!tempDir.isValid()) {
    qWarning() << "Failed to create temporary directory for extraction";
    return;
  }

  QString extractPath = tempDir.path();
  QString ext = QFileInfo(filePath).suffix().toLower();

  QProcess process;
  QString program;
  QStringList arguments;

  if (ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx") {
    program = "unzip";
    arguments << "-o" << filePath << "-d" << extractPath;
  } else if (ext == "7z" || ext == "rar" || ext == "iso") {
    program = "7z";
    arguments << "x" << filePath << "-o" + extractPath << "-y";
  } else if (ext == "tar" || ext == "gz") {
    program = "tar";
    arguments << "-xf" << filePath << "-C" << extractPath;
  } else {
    return; // Unsupported for deep scan
  }

  process.start(program, arguments);
  if (!process.waitForFinished(60000)) { // 1 minute timeout
    process.terminate();
    qWarning() << "Extraction timed out for:" << filePath;
    return;
  }

  if (process.exitCode() != 0) {
    qWarning() << "Extraction failed for:" << filePath;
    return;
  }

  // Scan extracted files
  QDirIterator it(extractPath,
                  QDir::Files | QDir::NoDotAndDotDot | QDir::Hidden,
                  QDirIterator::Subdirectories);
  while (it.hasNext()) {
    if (m_abortRequested)
      break;
    QString internalFilePath = it.next();
    QString relativePath = QDir(extractPath).relativeFilePath(internalFilePath);
    QString internalDisplayPath = displayPath + " -> " + relativePath;

    // Recursive call for internal files
    scanFileInternal(internalFilePath, internalDisplayPath);
  }
}

double Scanner::calculateEntropy(const QByteArray &data) {
  if (data.isEmpty())
    return 0.0;

  QMap<uchar, int> frequencies;
  for (int i = 0; i < data.size(); ++i) {
    frequencies[(uchar)data[i]]++;
  }

  double entropy = 0.0;
  double size = (double)data.size();
  for (int count : frequencies.values()) {
    double p = (double)count / size;
    if (p > 0)
      entropy -= p * (log(p) / log(2.0));
  }
  return entropy;
}

QByteArray Scanner::readScanContent(QFile &file) {
  qint64 size = file.size();
  
  // Small files (< 10MB): read entirely
  if (size <= 10LL * 1024 * 1024)
    return file.read(size);
  
  // Large files: read first 2MB + last 1MB (malware often at edges)
  QByteArray head = file.read(2 * 1024 * 1024);
  file.seek(size - 1024 * 1024);
  QByteArray tail = file.read(1024 * 1024);
  return head + tail;
}

QString Scanner::calculateFileHash(const QString &filePath) {
  QFile file(filePath);
  if (!file.open(QIODevice::ReadOnly)) {
    emit errorOccurred("Could not open file for scanning: " + filePath);
    return QString();
  }

  QCryptographicHash crypto(QCryptographicHash::Sha256);
  if (crypto.addData(&file)) {
    return QString(crypto.result().toHex());
  }
  return QString();
}
