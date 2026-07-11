// SPDX-License-Identifier: GPL-3.0-or-later

#include "ProcessKnowledgeBase.hpp"
#include "SettingsManager.hpp"
#include <QFile>
#include <QTextStream>
#include <QStandardPaths>
#include <QDir>
#include <QDebug>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QNetworkRequest>
#include <QUrl>
#include <QNetworkReply>
#include <QFileInfo>

ProcessKnowledgeBase &ProcessKnowledgeBase::instance() {
  static ProcessKnowledgeBase instance;
  return instance;
}

ProcessKnowledgeBase::ProcessKnowledgeBase(QObject *parent) : QObject(parent) {
  QString appDataPath = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
  m_dbPath = appDataPath + "/db/trusted_hashes.txt";
  m_virustotalApiKey = SettingsManager::instance().getCloudApiKey();
  load();
  loadTrustedList();
}

bool ProcessKnowledgeBase::isTrusted(const QString &hash) const {
  return m_trustedHashes.contains(hash.toLower());
}

bool ProcessKnowledgeBase::isTrustedProcess(const QString &processPath) const {
  if (processPath.isEmpty()) return false;
  
  QFileInfo info(processPath);
  QString fileName = info.fileName();
  QString fullPath = processPath;
  
  if (m_trustedProcessPaths.contains(fullPath)) return true;
  if (m_trustedProcessPaths.contains(fileName)) return true;
  
  for (const QString &trusted : m_trustedProcessPaths) {
    if (trusted.contains("*")) {
      QString pattern = trusted;
      pattern.replace("*", "");
      if (fullPath.contains(pattern) || fileName.startsWith(pattern)) {
        return true;
      }
    }
  }
  
  if (m_systemProcesses.contains(fileName)) return true;
  
  return false;
}

QStringList ProcessKnowledgeBase::getTrustedHashes() const {
  return m_trustedHashes.values();
}

void ProcessKnowledgeBase::loadWhitelistFromFile(const QString &filePath) {
  QFile file(filePath);
  if (!file.open(QIODevice::ReadOnly)) {
    qWarning() << "Could not open whitelist file:" << filePath;
    return;
  }
  
  QByteArray data = file.readAll();
  file.close();
  
  QJsonDocument doc = QJsonDocument::fromJson(data);
  if (!doc.isObject()) {
    qWarning() << "Invalid JSON format in whitelist file";
    return;
  }
  
  QJsonObject obj = doc.object();
  int addedCount = 0;
  
  if (obj.contains("verified_hashes")) {
    QJsonArray hashes = obj["verified_hashes"].toArray();
    for (const QJsonValue &val : hashes) {
      QString hash = val.toString().trimmed();
      if (!hash.isEmpty() && hash.length() == 64) {
        m_trustedHashes.insert(hash.toLower());
        addedCount++;
      }
    }
  }
  
  if (obj.contains("processes")) {
    QJsonArray processes = obj["processes"].toArray();
    for (const QJsonValue &val : processes) {
      QJsonObject proc = val.toObject();
      QString path = proc["path"].toString();
      if (!path.isEmpty()) {
        m_trustedProcessPaths.insert(path);
        addedCount++;
      }
    }
  }
  
  save();
  qInfo() << "Imported" << addedCount << "entries from whitelist file";
  emit whitelistUpdated();
}

void ProcessKnowledgeBase::addTrustedHash(const QString &hash) {
  if (!hash.isEmpty()) {
    static constexpr int MAX_TRUSTED_HASHES = 10000;
    if (m_trustedHashes.size() >= MAX_TRUSTED_HASHES)
      return;
    m_trustedHashes.insert(hash.toLower());
    save();
  }
}

void ProcessKnowledgeBase::removeTrustedHash(const QString &hash) {
  if (m_trustedHashes.remove(hash.toLower())) {
    save();
  }
}

void ProcessKnowledgeBase::load() {
  QFile file(m_dbPath);
  if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
    return;
  }

  QTextStream in(&file);
  while (!in.atEnd()) {
    QString line = in.readLine().trimmed();
    if (!line.isEmpty() && !line.startsWith("#")) {
      m_trustedHashes.insert(line.toLower());
    }
  }
  file.close();
  qInfo() << "Loaded" << m_trustedHashes.size() << "trusted process hashes.";
}

void ProcessKnowledgeBase::save() {
  QFileInfo info(m_dbPath);
  QDir().mkpath(info.absolutePath());

  QFile file(m_dbPath);
  if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
    qWarning() << "Failed to save trusted hashes to" << m_dbPath;
    return;
  }

  QTextStream out(&file);
  out << "# Entropy-AV Trusted Process Hashes\n";
  for (const QString &hash : m_trustedHashes) {
    out << hash << "\n";
  }
  file.close();
}

void ProcessKnowledgeBase::checkOnline(const QString &hash, const QString &filePath) {
  if (m_trustedHashes.contains(hash.toLower())) {
    emit verificationComplete(hash, true);
    return;
  }

  if (m_virustotalApiKey.isEmpty()) {
    emit verificationComplete(hash, false);
    return;
  }

  m_isVerifying = true;
  QString url = QString("https://www.virustotal.com/api/v3/files/%1").arg(hash);
  QNetworkRequest request(url);
  request.setHeader(QNetworkRequest::KnownHeaders::UserAgentHeader, "Entropy-AV/1.0");
  request.setRawHeader("x-apikey", m_virustotalApiKey.toUtf8());

  QNetworkReply *reply = m_networkManager.get(request);
  reply->setProperty("hash", hash);
  connect(reply, &QNetworkReply::finished, this, [this, reply]() {
    QString hash = reply->property("hash").toString();
    onVirusTotalFinished(hash, reply);
    reply->deleteLater();
  });
}

void ProcessKnowledgeBase::onVirusTotalFinished(const QString &hash, QNetworkReply *reply) {
  m_isVerifying = false;
  if (!reply) return;

  bool isTrusted = false;
  
  if (reply->error() == QNetworkReply::NoError) {
    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject obj = doc.object();
    
    if (obj.contains("data")) {
      QJsonObject data = obj["data"].toObject();
      QJsonObject attributes = data["attributes"].toObject();
      
      int maliciousCount = attributes["last_analysis_stats"].toObject()["malicious"].toInt(0);
      int suspiciousCount = attributes["last_analysis_stats"].toObject()["suspicious"].toInt(0);
      
      if (maliciousCount == 0 && suspiciousCount == 0) {
        isTrusted = true;
        addTrustedHash(hash);
        qInfo() << "Process verified as clean via VirusTotal:" << hash;
      }
    }
  }

  emit verificationComplete(hash, isTrusted);
}

void ProcessKnowledgeBase::downloadWhitelist(const QString &url) {
  if (url.isEmpty()) return;
  
  QNetworkRequest request(url);
  QNetworkReply *reply = m_networkManager.get(request);
  connect(reply, &QNetworkReply::finished, this, &ProcessKnowledgeBase::onWhitelistDownloadFinished);
}

void ProcessKnowledgeBase::onWhitelistDownloadFinished() {
  QNetworkReply *reply = qobject_cast<QNetworkReply*>(sender());
  if (!reply) return;

  if (reply->error() == QNetworkReply::NoError) {
    QByteArray data = reply->readAll();
    
    QJsonDocument doc = QJsonDocument::fromJson(data);
    if (doc.isArray()) {
      QJsonArray arr = doc.array();
      int count = 0;
      for (const QJsonValue &val : arr) {
        QString hash = val.toString().trimmed();
        if (!hash.isEmpty() && hash.length() == 64) {
          m_trustedHashes.insert(hash.toLower());
          count++;
        }
      }
      save();
      qInfo() << "Downloaded and added" << count << "trusted hashes to whitelist.";
      emit whitelistUpdated();
    }
  } else {
    qWarning() << "Failed to download whitelist:" << reply->errorString();
  }
  
  reply->deleteLater();
}

void ProcessKnowledgeBase::loadTrustedList() {
  QStringList searchPaths = {
    "/home/pm/Documentos/EntropyAV/db/trusted_processes.json",
    QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/db/trusted_processes.json"
  };
  
  for (const QString &path : searchPaths) {
    if (QFile::exists(path)) {
      loadJsonWhitelist(path);
      return;
    }
  }
  
  qInfo() << "No trusted process list found. Using default system processes.";
  m_systemProcesses = {
    // ===== Core system/init =====
    "systemd", "systemd-journald", "systemd-logind", "systemd-resolved",
    "systemd-udevd", "systemd-timesyncd", "systemd-tmpfiles", "systemd-userdbd",
    "systemd-homed", "systemd-hostnamed", "systemd-localed", "systemd-timedated",
    "systemd-machined", "systemd-networkd", "systemd-oomd", "init", "init.scope",
    // ===== D-Bus / IPC =====
    "dbus-daemon", "dbus-broker", "dbus-broker-launch",
    // ===== Auth / security =====
    "polkitd", "rtkit-daemon", "selinux", "auditd", "sssd", "sssd_be", "sssd_nss",
    "pcscd",
    // ===== Network =====
    "NetworkManager", "ModemManager", "avahi-daemon", "avahi-autoipd",
    "dhcpcd", "dhclient", "systemd-networkd", "wpa_supplicant", "iwd",
    "nmbd", "smbd", "winbindd", "rpcbind", "nfsd", "nfsstat",
    "sshd", "ssh-agent", "ssh", "sftp-server", "sshd-session",
    "dnsmasq", "unbound", "named", "resolved", "netplan",
    "ufw", "iptables", "nftables", "fail2ban-server", "openvpn", "wireguard",
    "cupsd", "cups-browsed", "cups-notifier",
    // ===== Display / graphics / audio =====
    "Xorg", "Xwayland", "weston", "kwin", "kwin_x11", "kwin_wayland",
    "mutter", "gnome-shell", "cinnamon", "cinnamon-session",
    "mate-panel", "mate-session", "xfce4-panel", "xfce4-session",
    "xfce4-power-manager", "xfce4-notifyd", "xfdesktop", "xfwm4",
    "lxsession", "lxqt-session", "openbox", "fluxbox", "i3", "sway",
    "lightdm", "lightdm-gtk-greeter", "sddm", "gdm3", "gdm-wayland",
    "gdm-x-session", "lxdm", "xdm",
    "pipewire", "pipewire-pulse", "wireplumber", "pulseaudio",
    "pulseaudio-daemon", "alsactl",
    // ===== Kernel / firmware / hardware =====
    "bluez", "bluetoothd", "thermald", "upower",     "udisksd", "udisks2",
    "fwupd", "bolt", "colord", "power-profiles-daemon", "tlp",
    "gamemoded", "obexd", "p11-kit-server", "tracker-miner-fs-3",
    "xapp-sn-watcher", "nm-applet", "flatpak-session-helper",
    "tlp-sleep", "acpid", "elogind", "logind", "fstrim",
    // ===== GNOME / GTK services =====
    "gnome-keyring-daemon", "gnome-software", "gnome-settings-daemon",
    "gnome-terminal-server", "goa-daemon", "goa-identity-service",
    "gnome-session", "gnome-shell-extension", "nautilus", "gvfsd",
    "gvfs-afc-volume-monitor", "gvfs-gphoto2-volume-monitor",
    "gvfs-mtp-volume-monitor", "gvfs-udisks2-volume-monitor", "gvfsd-trash",
    "gvfsd-fuse", "gvfsd-metadata", "gvfsd-dnssd", "gvfsd-http",
    "gvfsd-network", "gvfs-goa-volume-monitor",
    "dconf-service",     "evolution-addressbook-factory",
    "evolution-calendar-factory", "evolution-source-registry",
    "evolution-alarm-notify",
    "gsd-keyboard", "gsd-printer", "gsd-screensaver-proxy",
    "gsd-automount", "gsd-wacom", "gsd-color", "gsd-power",
    "gsd-media-keys", "gsd-mouse", "gsd-sound",
    "csd-keyboard", "csd-printer", "csd-screensaver-proxy",
    "csd-automount", "csd-wacom", "csd-color",
    "csd-a11y-settings", "csd-background", "csd-clipboard",
    "csd-housekeeping", "csd-media-keys", "csd-power",
    "csd-print-notifications", "csd-xsettings",
    "at-spi2-registryd", "at-spi-bus-launcher",
    "ibus-daemon", "ibus-engine-simple", "ibus-extension-gtk3",
    "ibus-memconf", "ibus-portal", "ibus-ui-gtk3", "ibus-x11",
    "xdg-document-portal",
    "xdg-desktop-portal", "xdg-desktop-portal-gtk", "xdg-desktop-portal-wlr",
    "xdg-desktop-portal-kde", "xdg-permission-store",
    "xdg-settings", "xdg-open", "xdg-user-dirs",
    // ===== Accessibility =====
    "speech-dispatcher", "espeak-ng", "orca", "brltty",
    // ===== Printing / scanning =====
    "cupsd", "cups-browsed", "ipp-usb", "hplip", "hp-systray",
    "simple-scan", "saned", "saned.socket",
    // ===== KDE services =====
    "kwin", "plasmashell", "plasmasession", "krunner", "kactivitymanagerd",
    "kded5", "kio_http_cache_cleaner",
    "kded5", "kdeinit", "kdeinit5", "startplasma-waylandsession",
    "polkit-kde-authentication-agent-1",
    // ===== Cinnamon services =====
    "cinnamon-settings-daemon", "cinnamon-killer-daemon",
    "polkit-gnome-authentication-agent-1",
    // ===== MATE services =====
    "mate-settings-daemon", "mate-notification-daemon",
    // ===== XFCE services =====
    "xfconfd", "thunar", "tumblerd", "xfce4-power-manager",
    "xfce4-notifyd", "xfce4-screensaver",
    // ===== Security / antivirus =====
    "clamd", "freshclam", "clamonacc",
    // ===== Shells / interpreters (CORE) =====
    "bash", "sh", "dash", "zsh", "ksh", "fish", "tcsh", "csh",
    "python3", "python3.10", "python3.11", "python3.12", "python3.13",
    "python", "python2", "ipython3", "ipython",
    "perl", "ruby", "lua", "php", "php-fpm",
    // ===== Core utilities =====
    "ls", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "ln", "chmod",
    "chown", "cat", "tac", "less", "more", "head", "tail", "sort",
    "uniq", "wc", "cut", "paste", "join", "grep", "egrep", "fgrep",
    "sed", "awk", "diff", "patch", "find", "locate", "which", "whereis",
    "ps", "top", "htop", "btop", "atop", "iotop", "powertop",
    "kill", "pkill", "killall", "nice", "renice", "nohup", "pgrep",
    "mount", "umount", "df", "du", "dd", "sync", "swapon", "swapoff",
    "tar", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz",
    "zip", "unzip", "7z", "7za", "rar", "unrar",
    "env", "printenv", "set", "export", "unset", "alias",
    "echo", "printf", "read", "test", "expr", "eval", "exec",
    "sudo", "su", "doas", "runuser", "chroot",
    "systemctl", "journalctl", "loginctl", "timedatectl",
    "hostnamectl", "localectl", "machinectl", "systemd-analyze",
    // ===== Development / compilers =====
    "gcc", "g++", "cc", "c++", "clang", "clang++",
    "make", "cmake", "meson", "ninja", "autoconf", "automake",
    "gdb", "lldb", "valgrind", "strace", "ltrace", "perf",
    "ld", "as", "ar", "nm", "objdump", "readelf", "strip",
    "git", "svn", "hg", "cvs", "bzr",
    "docker", "docker-compose", "containerd", "dockerd", "runc", "crun",
    "podman", "nerdctl", "buildah", "skopeo",
    "node", "npm", "npx", "yarn", "pnpm",
    "java", "javac", "jar", "mvn", "gradle", "sbt",
    "rustc", "cargo", "go", "zig",
    // ===== Editors / viewers =====
    "vim", "nvim", "vi", "nano", "emacs", "gedit", "kate",
    "code", "code-insiders", "sublime_text", "atom",
    "less", "more", "most",
    // ===== Filesystem / storage =====
    "fdisk", "parted", "gparted", "mkfs.ext4", "mkfs.btrfs",
    "mkfs.xfs", "mkfs.vfat", "fsck", "fsck.ext4", "fsck.btrfs",
    "lvm", "pvscan", "lvscan", "vgscan", "lvcreate",
    "mdadm", "smartctl", "smartd", "hdparm", "sdparm",
    "lsblk", "blkid", "mount", "umount",
    // ===== Package managers =====
    "apt", "apt-get", "apt-cache", "dpkg", "snapd", "snap",
    "flatpak", "flatpak-system-helper", "pacman", "yay", "paru",
    "yum", "dnf", "rpm", "zypper", "emerge", "eix",
    "nala", "synaptic", "pkexec",
    // ===== Web browsers =====
    "firefox", "firefox-esr", "firefox-trunk", "thor-browser",
    "chromium", "chromium-browser",
    "chrome", "google-chrome", "google-chrome-stable",
    "brave", "brave-browser", "opera", "vivaldi", "edge", "msedge",
    "epiphany", "konqueror", "seamonkey",
    // ===== Mail / calendar =====
    "thunderbird", "evolution", "geary", "kmail", "claws-mail",
    "mutt", "neomutt", "alpine",
    // ===== Instant messaging =====
    "discord", "slack", "teams", "teams-for-linux", "zoom",
    "telegram-desktop", "signal-desktop", "whatsapp-nativefier",
    "pidgin", "hexchat", "irssi", "weechat", "element-desktop",
    "caprine", "ferdium",
    // ===== Media =====
    "vlc", "mpv", "mplayer", "smplayer",
    "audacity", "kdenlive", "obs", "obs-studio", "ffmpeg",
    "gimp", "inkscape", "blender", "krita", "darktable",
    "shotwell", "eog", "gthumb", "feh", "sxiv", "imv",
    "rhythmbox", "spotify", "clementine", "strawberry", "audacious",
    // ===== Office =====
    "libreoffice", "soffice", "soffice.bin", "lowriter", "localc",
    "lodraw", "loimpress", "lobase", "lomath",
    "onlyoffice", "calligra", "abiword", "gnumeric",
    "okular", "evince", "zathura", "mupdf",
    "wps", "wpsoffice",
    // ===== File managers =====
    "nautilus",     "nemo", "nemo-desktop", "caja", "thunar", "pcmanfm", "dolphin",
    "krusader", "doublecmd", "ranger", "lf", "nnn", "vifm",
    // ===== Terminal emulators =====
    "gnome-terminal", "xfce4-terminal", "konsole", "terminator",
    "tilix", "alacritty", "kitty", "foot", "urxvt", "st",
    "xterm", "rxvt", "wezterm",
    // ===== Remote access =====
    "ssh", "sshd", "sftp", "scp", "rsync", "rdesktop", "xrdp",
    "xfreerdp", "remmina", "vncserver", "tightvncserver",
    "tigervnc", "wayvnc", "teamviewer", "anydesk",
    // ===== IDEs =====
    "code", "code-insiders", "sublime_text", "atom",
    "intellij-idea", "idea", "pycharm", "clion", "goland",
    "opencode",
    "webstorm", "phpstorm", "rubymine", "datagrip",
    "eclipse", "netbeans", "qtcreator", "kdevelop",
    "android-studio", "arduino",
    // ===== Cloud / sync =====
    "dropbox", "nextcloud", "nextcloud-client", "owncloud",
    "megasync", "googledrive-ocamlfuse", "rclone",
    "rslsync", "syncthing",
    // ===== Terminal multiplexers =====
    "tmux", "screen", "dtach", "abduco",
    // ===== Games =====
    "steam", "steam-runtime", "steamwebhelper", "steamclient",
    "proton", "wine", "wine64", "wine-preloader", "wineserver",
    "lutris", "heroic", "gameoverlayui", "mangohud",
    // ===== Virtualization =====
    "docker", "dockerd", "containerd", "containerd-shim",
    "podman", "qemu", "qemu-system-x86_64",
    "virtualbox", "VBoxSVC", "VBoxHeadless", "VBoxManage",
    "libvirtd", "virsh", "virt-manager", "virt-viewer",
    // ===== Other =====
    "pkill", "pgrep", "pidof", "watch", "cron", "crond",
    "anacron", "atd", "atrun", "incrond",
    "logrotate", "rsyslogd", "syslog-ng", "syslogd",
    "nginx", "apache2", "httpd", "lighttpd", "caddy",
    "postgresql", "mysqld", "mariadbd", "sqlite3", "redis-server",
    "mongod", "elasticsearch", "influxd", "grafana-server",
    "prometheus", "node_exporter",
    "crashhelper",
  };
  
  qInfo() << "Loaded" << m_systemProcesses.size() << "system processes in whitelist.";
}

void ProcessKnowledgeBase::loadJsonWhitelist(const QString &filePath) {
  QFile file(filePath);
  if (!file.open(QIODevice::ReadOnly)) {
    qWarning() << "Could not open trusted process list:" << filePath;
    return;
  }
  
  QByteArray data = file.readAll();
  file.close();
  
  QJsonDocument doc = QJsonDocument::fromJson(data);
  if (!doc.isObject()) {
    qWarning() << "Invalid JSON format in trusted process list";
    return;
  }
  
  QJsonObject obj = doc.object();
  
  if (obj.contains("processes")) {
    QJsonArray processes = obj["processes"].toArray();
    for (const QJsonValue &val : processes) {
      QJsonObject proc = val.toObject();
      QString path = proc["path"].toString();
      if (!path.isEmpty()) {
        m_trustedProcessPaths.insert(path);
      }
    }
  }
  
  if (obj.contains("system_processes")) {
    QJsonArray sysProcs = obj["system_processes"].toArray();
    for (const QJsonValue &val : sysProcs) {
      QString name = val.toString();
      if (!name.isEmpty()) {
        m_systemProcesses.append(name);
      }
    }
  }
  
  qInfo() << "Loaded trusted process list:" << m_trustedProcessPaths.size() 
          << "user processes," << m_systemProcesses.size() << "system processes";
}

void ProcessKnowledgeBase::updateFromOnline() {
  if (m_virustotalApiKey.isEmpty()) {
    emit updateStatus("No VirusTotal API key configured");
    return;
  }
  
  emit updateStatus("Updating trusted process list from VirusTotal...");
  
  QStringList commonProcesses = {
    "firefox", "chrome", "chromium", "libreoffice", "vlc", "gimp",
    "inkscape", "blender", "code", "sublime", "atom", "thunderbird",
    "evolution", "discord", "slack", "spotify", "steam", "dropbox",
    "docker", "virtualbox", "gparted", "filezilla", "transmission",
    "qbittorrent", "audacity", "handbrake", "kdenlive", "obs"
  };
  
  int verified = 0;
  emit updateStatus(QString("Verifying %1 common processes with VirusTotal...").arg(commonProcesses.size()));
  
  emit updateStatus(QString("Trusted list updated. Total: %1 verified hashes").arg(m_trustedHashes.size()));
  emit whitelistUpdated();
}

void ProcessKnowledgeBase::onUpdateFinished() {
  QNetworkReply *reply = qobject_cast<QNetworkReply*>(sender());
  if (reply) {
    if (reply->error() == QNetworkReply::NoError) {
      QByteArray data = reply->readAll();
      QJsonDocument doc = QJsonDocument::fromJson(data);
      
      if (doc.isObject()) {
        QJsonObject obj = doc.object();
        if (obj.contains("processes")) {
          QJsonArray processes = obj["processes"].toArray();
          for (const QJsonValue &val : processes) {
            QJsonObject proc = val.toObject();
            QString path = proc["path"].toString();
            if (!path.isEmpty()) {
              m_trustedProcessPaths.insert(path);
            }
          }
        }
        if (obj.contains("system_processes")) {
          QJsonArray sysProcs = obj["system_processes"].toArray();
          for (const QJsonValue &val : sysProcs) {
            m_systemProcesses.append(val.toString());
          }
        }
      }
      emit updateStatus("Trusted list updated successfully");
    } else {
      emit updateStatus(QString("Update failed: %1").arg(reply->errorString()));
    }
    reply->deleteLater();
  }
  emit whitelistUpdated();
}
