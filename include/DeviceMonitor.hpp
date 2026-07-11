// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef DEVICEMONITOR_HPP
#define DEVICEMONITOR_HPP

#include <atomic>
#include <functional>
#include <string>
#include <thread>
#include <vector>

// Forward declaration for platform specific handles
struct udev;
struct udev_monitor;

class DeviceMonitor {
public:
  using DeviceCallback = std::function<void(std::string mountPoint)>;

  DeviceMonitor();
  ~DeviceMonitor();

  bool start();
  void stop();

  void setOnDeviceAdded(DeviceCallback callback);
  void setOnDeviceRemoved(DeviceCallback callback);

  static std::string getMountPoint(const std::string &devNode);
  static std::vector<std::pair<std::string, std::string>> getMountedDevices();

private:
  void monitorLoop();

  struct udev *udev_ctx;
  struct udev_monitor *udev_mon;

  std::atomic<bool> running;
  std::thread monitorThread;

  DeviceCallback onDeviceAdded;
  DeviceCallback onDeviceRemoved;
};

#endif // DEVICEMONITOR_HPP
