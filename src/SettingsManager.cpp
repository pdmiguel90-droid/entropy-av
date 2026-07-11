// SPDX-License-Identifier: GPL-3.0-or-later

#include "SettingsManager.hpp"

SettingsManager &SettingsManager::instance() {
  static SettingsManager instance;
  return instance;
}

SettingsManager::SettingsManager() : settings("Entropy-AV", "Entropy-AV") {
  // Set defaults if not present
  if (!settings.contains("theme")) {
    settings.setValue("theme", "dark");
  }
  if (!settings.contains("updateServerUrl")) {
    settings.setValue("updateServerUrl",
                      "https://database.clamav.net/main.cvd");
  }
  if (!settings.contains("autoScanEnabled")) {
    settings.setValue("autoScanEnabled", true);
  }
  if (!settings.contains("autoScanType")) {
    settings.setValue("autoScanType", "quick");
  }
  if (!settings.contains("historyRetentionDays")) {
    settings.setValue("historyRetentionDays", 30);
  }
  if (!settings.contains("heuristicEnabled")) {
    settings.setValue("heuristicEnabled", true);
  }
  if (!settings.contains("heuristicSensitivity")) {
    settings.setValue("heuristicSensitivity", "medium");
  }
  if (!settings.contains("cloudEnabled")) {
    settings.setValue("cloudEnabled", false);
  }
  if (!settings.contains("cloudApiKey")) {
    settings.setValue("cloudApiKey", "");
  }
  if (!settings.contains("localScanEnabled")) {
    settings.setValue("localScanEnabled", true);
  }
  if (!settings.contains("realTimeProtectionEnabled")) {
    settings.setValue("realTimeProtectionEnabled", true);
  }
  if (!settings.contains("scanOnOpenEnabled")) {
    settings.setValue("scanOnOpenEnabled", true);
  }
  if (!settings.contains("scanOnCreateEnabled")) {
    settings.setValue("scanOnCreateEnabled", true);
  }
  if (!settings.contains("maxFileSizeMB")) {
    settings.setValue("maxFileSizeMB", 100);
  }
  if (!settings.contains("processMonitoringEnabled")) {
    settings.setValue("processMonitoringEnabled", true);
  }
  if (!settings.contains("showCrossPlatformThreats")) {
    settings.setValue("showCrossPlatformThreats", true);
  }
  if (!settings.contains("autoUpdateEnabled")) {
    settings.setValue("autoUpdateEnabled", true);
  }
  if (!settings.contains("autoUpdateIntervalHours")) {
    settings.setValue("autoUpdateIntervalHours", 24);
  }
  if (!settings.contains("autoTerminateProcesses")) {
    settings.setValue("autoTerminateProcesses", false);
  }
}

QString SettingsManager::getTheme() const {
  return settings.value("theme", "dark").toString();
}

void SettingsManager::setTheme(const QString &theme) {
  settings.setValue("theme", theme);
}

QString SettingsManager::getUpdateServerUrl() const {
  return settings.value("updateServerUrl", "http://localhost:8000/main.ndb")
      .toString();
}

void SettingsManager::setUpdateServerUrl(const QString &url) {
  settings.setValue("updateServerUrl", url);
}

bool SettingsManager::getAutoScanEnabled() const {
  return settings.value("autoScanEnabled", true).toBool();
}

void SettingsManager::setAutoScanEnabled(bool enabled) {
  settings.setValue("autoScanEnabled", enabled);
  emit settingsChanged();
}

QString SettingsManager::getAutoScanType() const {
  return settings.value("autoScanType", "quick").toString();
}

void SettingsManager::setAutoScanType(const QString &type) {
  settings.setValue("autoScanType", type);
  emit settingsChanged();
}

bool SettingsManager::getHeuristicEnabled() const {
  return settings.value("heuristicEnabled", true).toBool();
}

void SettingsManager::setHeuristicEnabled(bool enabled) {
  settings.setValue("heuristicEnabled", enabled);
  emit settingsChanged();
}

QString SettingsManager::getHeuristicSensitivity() const {
  return settings.value("heuristicSensitivity", "medium").toString();
}

void SettingsManager::setHeuristicSensitivity(const QString &sensitivity) {
  settings.setValue("heuristicSensitivity", sensitivity);
  emit settingsChanged();
}

bool SettingsManager::getCloudEnabled() const {
  return settings.value("cloudEnabled", false).toBool();
}

void SettingsManager::setCloudEnabled(bool enabled) {
  settings.setValue("cloudEnabled", enabled);
  emit settingsChanged();
}

QString SettingsManager::getCloudApiKey() const {
  return settings.value("cloudApiKey", "").toString();
}

void SettingsManager::setCloudApiKey(const QString &key) {
  settings.setValue("cloudApiKey", key);
}

bool SettingsManager::getLocalScanEnabled() const {
  return settings.value("localScanEnabled", true).toBool();
}

void SettingsManager::setLocalScanEnabled(bool enabled) {
  settings.setValue("localScanEnabled", enabled);
  emit settingsChanged();
}

int SettingsManager::getHistoryRetentionDays() const {
  return settings.value("historyRetentionDays", 30).toInt();
}

void SettingsManager::setHistoryRetentionDays(int days) {
  settings.setValue("historyRetentionDays", days);
}

QVariant SettingsManager::getValue(const QString &key,
                                   const QVariant &defaultValue) const {
  return settings.value(key, defaultValue);
}

void SettingsManager::setValue(const QString &key, const QVariant &value) {
  settings.setValue(key, value);
}

// Real-Time Protection
bool SettingsManager::getRealTimeProtectionEnabled() const {
  return settings.value("realTimeProtectionEnabled", true).toBool();
}

void SettingsManager::setRealTimeProtectionEnabled(bool enabled) {
  settings.setValue("realTimeProtectionEnabled", enabled);
  emit settingsChanged();
}

bool SettingsManager::getScanOnOpenEnabled() const {
  return settings.value("scanOnOpenEnabled", true).toBool();
}

void SettingsManager::setScanOnOpenEnabled(bool enabled) {
  settings.setValue("scanOnOpenEnabled", enabled);
  emit settingsChanged();
}

bool SettingsManager::getScanOnCreateEnabled() const {
  return settings.value("scanOnCreateEnabled", true).toBool();
}

void SettingsManager::setScanOnCreateEnabled(bool enabled) {
  settings.setValue("scanOnCreateEnabled", enabled);
  emit settingsChanged();
}

int SettingsManager::getMaxFileSizeMB() const {
  return settings.value("maxFileSizeMB", 100).toInt();
}

void SettingsManager::setMaxFileSizeMB(int sizeMB) {
  settings.setValue("maxFileSizeMB", sizeMB);
  emit settingsChanged();
}

bool SettingsManager::getProcessMonitoringEnabled() const {
  return settings.value("processMonitoringEnabled", true).toBool();
}

void SettingsManager::setProcessMonitoringEnabled(bool enabled) {
  settings.setValue("processMonitoringEnabled", enabled);
  emit settingsChanged();
}

bool SettingsManager::getAutoTerminateProcesses() const {
  return settings.value("autoTerminateProcesses", false).toBool();
}

void SettingsManager::setAutoTerminateProcesses(bool enabled) {
  settings.setValue("autoTerminateProcesses", enabled);
  emit settingsChanged();
}

bool SettingsManager::getInteractiveNotificationsEnabled() const {
  return settings.value("interactiveNotificationsEnabled", true).toBool();
}

void SettingsManager::setInteractiveNotificationsEnabled(bool enabled) {
  settings.setValue("interactiveNotificationsEnabled", enabled);
  emit settingsChanged();
}

bool SettingsManager::getOnlineSignatureUpdatesEnabled() const {
  return settings.value("onlineSignatureUpdatesEnabled", true).toBool();
}

void SettingsManager::setOnlineSignatureUpdatesEnabled(bool enabled) {
  settings.setValue("onlineSignatureUpdatesEnabled", enabled);
  emit settingsChanged();
}

bool SettingsManager::getShowCrossPlatformThreats() const {
  return settings.value("showCrossPlatformThreats", true).toBool();
}

void SettingsManager::setShowCrossPlatformThreats(bool enabled) {
  settings.setValue("showCrossPlatformThreats", enabled);
  emit settingsChanged();
}

bool SettingsManager::getAutoUpdateEnabled() const {
  return settings.value("autoUpdateEnabled", true).toBool();
}

void SettingsManager::setAutoUpdateEnabled(bool enabled) {
  settings.setValue("autoUpdateEnabled", enabled);
  emit settingsChanged();
}

int SettingsManager::getAutoUpdateIntervalHours() const {
  return settings.value("autoUpdateIntervalHours", 24).toInt();
}

void SettingsManager::setAutoUpdateIntervalHours(int hours) {
  settings.setValue("autoUpdateIntervalHours", hours);
  emit settingsChanged();
}
