// SPDX-License-Identifier: GPL-3.0-or-later

#include "DeviceMonitor.hpp"
#include <iostream>
#include <libudev.h>
#include <mntent.h>
#include <poll.h>
#include <unistd.h>

DeviceMonitor::DeviceMonitor()
    : udev_ctx(nullptr), udev_mon(nullptr), running(false) {
  udev_ctx = udev_new();
  if (!udev_ctx) {
    std::cerr << "Failed to create udev context" << std::endl;
  }
}

DeviceMonitor::~DeviceMonitor() {
  stop();
  if (udev_ctx) {
    udev_unref(udev_ctx);
  }
}

bool DeviceMonitor::start() {
  if (!udev_ctx)
    return false;
  if (running)
    return true;

  udev_mon = udev_monitor_new_from_netlink(udev_ctx, "udev");
  if (!udev_mon) {
    std::cerr << "Failed to create udev monitor" << std::endl;
    return false;
  }

  udev_monitor_filter_add_match_subsystem_devtype(udev_mon, "block",
                                                  "partition");
  udev_monitor_enable_receiving(udev_mon);

  running = true;
  monitorThread = std::thread(&DeviceMonitor::monitorLoop, this);
  return true;
}

void DeviceMonitor::stop() {
  running = false;
  if (monitorThread.joinable()) {
    monitorThread.join();
  }
  if (udev_mon) {
    udev_monitor_unref(udev_mon);
    udev_mon = nullptr;
  }
}

void DeviceMonitor::setOnDeviceAdded(DeviceCallback callback) {
  onDeviceAdded = callback;
}

void DeviceMonitor::setOnDeviceRemoved(DeviceCallback callback) {
  onDeviceRemoved = callback;
}

std::string DeviceMonitor::getMountPoint(const std::string &devNodeStr) {
  // Poll /proc/mounts to see if it is mounted
  // We might retry a few times because udev event happens before udisks handles
  // the mount
  for (int i = 0; i < 5; ++i) {
    FILE *mtab = setmntent("/proc/mounts", "r");
    if (mtab) {
      struct mntent *mnt;
      while ((mnt = getmntent(mtab))) {
        if (devNodeStr == mnt->mnt_fsname) {
          std::string mountPoint = mnt->mnt_dir;
          endmntent(mtab);
          return mountPoint;
        }
      }
      endmntent(mtab);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }

  return ""; // Not mounted yet or failed
}

std::vector<std::pair<std::string, std::string>>
DeviceMonitor::getMountedDevices() {
  std::vector<std::pair<std::string, std::string>> devices;
  FILE *mtab = setmntent("/proc/mounts", "r");
  if (mtab) {
    struct mntent *mnt;
    while ((mnt = getmntent(mtab))) {
      std::string dev = mnt->mnt_fsname;
      // Filter for common removable device patterns
      if (dev.find("/dev/sd") == 0 || dev.find("/dev/mmcblk") == 0) {
        // Skip common system partitions (rough heuristic)
        std::string target = mnt->mnt_dir;
        if (target != "/" && target != "/boot" && target.find("/home") != 0 &&
            target.find("/var") != 0) {
          devices.push_back({dev, target});
        }
      }
    }
    endmntent(mtab);
  }
  return devices;
}

void DeviceMonitor::monitorLoop() {
  int fd = udev_monitor_get_fd(udev_mon);

  while (running) {
    struct pollfd fds = {fd, POLLIN, 0};
    int ret = poll(&fds, 1, 1000); // 1 second timeout

    if (ret > 0 && (fds.revents & POLLIN)) {
      struct udev_device *dev = udev_monitor_receive_device(udev_mon);
      if (dev) {
        const char *action = udev_device_get_action(dev);
        const char *devnode = udev_device_get_devnode(dev);
        std::string node = devnode ? std::string(devnode) : "";

        if (!node.empty()) {
          if (action && std::string(action) == "add") {
            // Logic to find mount point might require a small delay or checking
            // /proc/mounts
            if (onDeviceAdded)
              onDeviceAdded(node);
          } else if (action && std::string(action) == "remove") {
            if (onDeviceRemoved)
              onDeviceRemoved(node);
          }

          udev_device_unref(dev);
        }
      }
    }
  }
}
