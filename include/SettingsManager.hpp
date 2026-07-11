// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SETTINGSMANAGER_HPP
#define SETTINGSMANAGER_HPP

#include <QObject>
#include <QSettings>
#include <QString>
#include <QVariant>

class SettingsManager : public QObject {
  Q_OBJECT
public:
  static SettingsManager &instance();

signals:
  void settingsChanged();

public:
  // Theme
  QString getTheme() const;
  void setTheme(const QString &theme);

  // Update Server
  QString getUpdateServerUrl() const;
  void setUpdateServerUrl(const QString &url);

  // Auto-scan
  bool getAutoScanEnabled() const;
  void setAutoScanEnabled(bool enabled);
  QString getAutoScanType() const;
  void setAutoScanType(const QString &type);

  // Heuristics
  bool getHeuristicEnabled() const;
  void setHeuristicEnabled(bool enabled);
  QString getHeuristicSensitivity() const;
  void setHeuristicSensitivity(const QString &sensitivity);

  // Cloud Protection
  bool getCloudEnabled() const;
  void setCloudEnabled(bool enabled);
  QString getCloudApiKey() const;
  void setCloudApiKey(const QString &key);

  // Local Scan
  bool getLocalScanEnabled() const;
  void setLocalScanEnabled(bool enabled);

  // Real-Time Protection
  bool getRealTimeProtectionEnabled() const;
  void setRealTimeProtectionEnabled(bool enabled);
  bool getScanOnOpenEnabled() const;
  void setScanOnOpenEnabled(bool enabled);
  bool getScanOnCreateEnabled() const;
  void setScanOnCreateEnabled(bool enabled);
  int getMaxFileSizeMB() const;
  void setMaxFileSizeMB(int sizeMB);

  // History retention (days)
  int getHistoryRetentionDays() const;
  void setHistoryRetentionDays(int days);

  // Process Monitoring
  bool getProcessMonitoringEnabled() const;
  void setProcessMonitoringEnabled(bool enabled);
  bool getAutoTerminateProcesses() const;
  void setAutoTerminateProcesses(bool enabled);
  bool getInteractiveNotificationsEnabled() const;
  void setInteractiveNotificationsEnabled(bool enabled);
  bool getOnlineSignatureUpdatesEnabled() const;
  void setOnlineSignatureUpdatesEnabled(bool enabled);

  // Cross-Platform Threats
  bool getShowCrossPlatformThreats() const;
  void setShowCrossPlatformThreats(bool enabled);

  // Auto-Update
  bool getAutoUpdateEnabled() const;
  void setAutoUpdateEnabled(bool enabled);
  int getAutoUpdateIntervalHours() const;
  void setAutoUpdateIntervalHours(int hours);

  // Generic access
  QVariant getValue(const QString &key,
                    const QVariant &defaultValue = QVariant()) const;
  void setValue(const QString &key, const QVariant &value);

private:
  SettingsManager();
  ~SettingsManager() = default;
  SettingsManager(const SettingsManager &) = delete;
  SettingsManager &operator=(const SettingsManager &) = delete;

  QSettings settings;
};

#endif // SETTINGSMANAGER_HPP
