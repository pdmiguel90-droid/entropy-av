// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SCANNER_HPP
#define SCANNER_HPP

#include "SignatureDatabase.hpp"
#include <QByteArray>
#include <QFile>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QSysInfo>
#include <atomic>

// Target OS detection for multi-platform heuristic analysis
enum class TargetOS { Windows, Linux, macOS, Unknown };

// Risk scoring structure for heuristic analysis
struct HeuristicResult {
  QString threatName;
  int riskScore; // 0-100
  QStringList reasons;

  HeuristicResult() : riskScore(0) {}
};

class Scanner : public QObject {
  Q_OBJECT

public:
  explicit Scanner(SignatureDatabase &db, QObject *parent = nullptr);
  Q_INVOKABLE void scanPath(const QString &path, bool recursive);
  Q_INVOKABLE void scanAllProcesses();
  Q_INVOKABLE void scanProcess(int pid, const QString &path);
  void stop();
  void pause();
  void resume();
  bool isRunning() const { return m_isRunning; }
  bool isPaused() const { return m_paused; }

signals:
  void scanStarted(const QString &path);
  void fileScanned(const QString &filePath);
  void virusFound(const QString &filePath, const QString &virusName,
                  const QString &source);
  void heuristicThreatFound(const QString &filePath, const QString &threatName,
                            const QString &source);
  void scanFinished();
  void processThreatFound(int pid, const QString &filePath,
                          const QString &threatName);
  void processScanned(int pid, const QString &filePath, bool isClean,
                      const QString &threatName = "");
  void errorOccurred(const QString &msg);
  void progress(int filesScanned, int threatsFound);
  void scanComplete(int totalFiles, int totalThreats);
  void scanCancelled();

  /**
   * @brief Emitted when a cloud API returns a threat result after scan completes.
   */
  void cloudResultReady(const QString &filePath, const QString &threatName,
                        const QString &source);

public slots:
  void onCloudThreatFound(const QString &filePath, const QString &threatName,
                          const QString &source, int pid = 0);

public:
  QString calculateFileHash(const QString &filePath);
  QString runHeuristics(const QString &filePath, const QByteArray &content);
  void degradeCrossPlatformThreat(QString &virusName, const QString &filePath);

private:
  SignatureDatabase &db;
  std::atomic<bool> m_abortRequested{false};
  std::atomic<bool> m_isRunning{false};
  std::atomic<bool> m_paused{false};
  int m_totalFiles = 0;
  int m_threatsFound = 0;
  TargetOS m_hostOS;

  // Advanced Analysis
  void scanFileInternal(const QString &filePath, const QString &displayPath);

  // OS-specific heuristics
  TargetOS detectTargetOS(const QString &filePath, const QByteArray &content);
  HeuristicResult runLinuxHeuristics(const QString &filePath,
                                     const QByteArray &content);
  HeuristicResult runMacOSHeuristics(const QString &filePath,
                                     const QByteArray &content);
  HeuristicResult runWindowsHeuristics(const QString &filePath,
                                       const QByteArray &content);

  // Risk scoring system
  HeuristicResult calculateRiskScore(const QString &filePath,
                                     const QByteArray &content,
                                     TargetOS targetOS);

  // Utility functions
  QString classifyVirus(const QString &rawName);
  bool isArchive(const QString &filePath);
  void scanArchive(const QString &filePath, const QString &displayPath);
  double calculateEntropy(const QByteArray &data);
  QByteArray readScanContent(QFile &file);

  // Helper functions
  bool isInSystemPath(const QString &filePath);
  bool isInRemovablePath(const QString &filePath);
  bool isObfuscated(const QByteArray &content);
};

#endif // SCANNER_HPP
