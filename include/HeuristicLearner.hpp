// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef HEURISTICLEARNER_HPP
#define HEURISTICLEARNER_HPP

#include <QHash>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QSqlDatabase>
#include <array>

class HeuristicLearner : public QObject {
  Q_OBJECT

public:
  static HeuristicLearner &instance();

  enum FeatureIndex {
    FI_InTempDir,
    FI_InRemovableMedia,
    FI_InUserHome,
    FI_InSystemPath,
    FI_IsExecutable,
    FI_IsDisguisedExecutable,
    FI_IsPacked,
    FI_HasHighEntropy,
    FI_AboveScore40,
    FI_IsDestructive,
    FI_HasDownloadAndExec,
    FI_HasPersistence,
    FI_HasPrivilegeEscalation,
    FI_IsObfuscated,
    FI_HasNetworkSocket,
    FI_SandboxNetwork,
    FI_SandboxProcessSpawn,
    FI_SandboxFileWrite,
    FI_SandboxSignals,
    FI_COUNT
  };

  struct Features {
    bool inTempDir = false;
    bool inRemovableMedia = false;
    bool inUserHome = false;
    bool inSystemPath = false;
    bool isExecutable = false;
    bool isDisguisedExecutable = false;
    bool isPacked = false;
    bool hasHighEntropy = false;
    bool heuristicAboveScore40 = false;
    bool isDestructive = false;
    bool hasDownloadAndExec = false;
    bool hasPersistence = false;
    bool hasPrivilegeEscalation = false;
    bool isObfuscated = false;
    bool hasNetworkSocket = false;
    bool sandboxNetwork = false;
    bool sandboxProcessSpawn = false;
    bool sandboxFileWrite = false;
    bool sandboxSignals = false;

    bool get(int idx) const;
  };

  enum Verdict { Unknown = 0, KnownClean, KnownMalicious };

  Verdict hashVerdict(const QString &sha256);
  void recordScan(const QString &sha256, const QString &filePath,
                  const Features &features, int heuristicScore);
  void recordVerdict(const QString &sha256, bool isMalicious);
  void recordVerdictByPath(const QString &filePath, bool isMalicious);
  double predict(const Features &features) const;

  int totalTrained() const;
  double truePositiveRate() const;

private:
  HeuristicLearner();
  ~HeuristicLearner() override;
  void initDatabase();
  void loadModel();
  void saveModel();
  void train(const Features &features, bool isMalicious);

  struct ScanRecord {
    QString sha256;
    Features features;
  };

  mutable QMutex m_mutex;
  QHash<QString, ScanRecord> m_pendingScans;
  QSqlDatabase m_db;

  int m_totalMalware = 1;
  int m_totalClean = 1;
  std::array<int, FI_COUNT> m_featMalware{};
  std::array<int, FI_COUNT> m_featClean{};
};

#endif
