// SPDX-License-Identifier: GPL-3.0-or-later

#include "CloudSignatureManager.hpp"
#include "DeviceMonitor.hpp"

#include "MainWindow.hpp"
#include "ProcessMonitor.hpp"
#include "IntegrityBaseline.hpp"
#include "QuarantineManager.hpp"
#include "RealTimeProtector.hpp"
#include "ScanHistoryManager.hpp"
#include "Scanner.hpp"
#include "Sandbox.hpp"
#include "SettingsManager.hpp"
#include "SignatureDatabase.hpp"
#include "TrayIcon.hpp"
#include "UpdateManager.hpp"
#include "NativeMessagingHost.hpp"
#include "ArpMonitor.hpp"
#include "NetworkMonitor.hpp"
#include "PortScanDetector.hpp"
#include "StyledDialog.hpp"
#include <QApplication>
#include <QDir>
#include <QFileDialog>
#include <QLocale>
#include <QLockFile>
#include <QMessageBox>
#include <QProcess>
#include <QStandardPaths>
#include <QThread>
#include <string>
#include <functional>
#include <QQueue>
#include <atomic>
#include <QAtomicInt>
#include <QLocalSocket>
#include <QLocalServer>
#include <QEventLoop>
#include <QFutureWatcher>
#include <QTimer>
#include <QQueue>
#include <QMutex>
#include <memory>

// Static pipe name for single-instance IPC
static const QString IPC_PIPE = "entropy-av-ipc";

// We need to handle the callback from DeviceMonitor (which is in a separate
// thread) and update the UI in the main thread.
void onDeviceAdded(MainWindow *win, TrayIcon *tray,
                   RealTimeProtector *rtProtector, const std::string &node) {
  QString msg =
      QString("Device inserted: %1").arg(QString::fromStdString(node));

  // Thread-safe UI update
  QMetaObject::invokeMethod(win, [win, msg, node]() {
    win->addLog(msg);

    // Trigger the scan prompt dialog
    win->promptScan(QString::fromStdString(node));
  });

  QMetaObject::invokeMethod(
      tray, [tray, msg]() { tray->showMessage("USB Detected", msg); });

  // Enable real-time protection for this device
  QString mountPoint =
      QString::fromStdString(DeviceMonitor::getMountPoint(node));
  if (!mountPoint.isEmpty() && rtProtector &&
      SettingsManager::instance().getRealTimeProtectionEnabled()) {
    QMetaObject::invokeMethod(rtProtector, [rtProtector, mountPoint, win]() {
      if (rtProtector->addWatchPath(mountPoint)) {
        QMetaObject::invokeMethod(win, [win, mountPoint]() {
          win->addLog(QString("🛡️ Real-time protection enabled for: %1")
                          .arg(mountPoint));
        });
      }
    });
  }
}

void onDeviceRemoved(MainWindow *win, TrayIcon *tray,
                     RealTimeProtector *rtProtector, const std::string &node) {
  QString msg = QString("Device removed: %1").arg(QString::fromStdString(node));

  QMetaObject::invokeMethod(win, [win, msg]() {
    win->addLog(msg);
    win->setStatus("Status: System Protected");
  });

  // Remove real-time protection for this device
  QString mountPoint =
      QString::fromStdString(DeviceMonitor::getMountPoint(node));
  if (!mountPoint.isEmpty() && rtProtector) {
    QMetaObject::invokeMethod(rtProtector, [rtProtector, mountPoint]() {
      rtProtector->removeWatchPath(mountPoint);
    });
  }
}

int main(int argc, char *argv[]) {
  // Try single-instance IPC first (before creating any app)
  if (argc > 2 && QString(argv[1]) == "--scan-file") {
    QString path = QString(argv[2]);
    QLocalSocket socket;
    socket.connectToServer(IPC_PIPE);
    if (socket.waitForConnected(500)) {
      // Running instance found, send path and exit
      QByteArray msg = ("scan:" + path).toUtf8();
      socket.write(msg);
      socket.waitForBytesWritten(1000);
      return 0;
    }
    // No running instance, fall through to headless scan below
  }

  // Handle CLI-only commands before creating the full GUI application
  if (argc > 2) {
    QString arg1 = QString(argv[1]);
    QString path = QString(argv[2]);

    if (arg1 == "--scan-file") {
      QCoreApplication app(argc, argv);
      app.setApplicationName("Entropy-AV");
      app.setOrganizationName("Entropy-AV");
      QString appDataPath =
          QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
      QString dbPath = appDataPath + "/db";
      SignatureDatabase db;
      db.loadFromDir(dbPath);
      Scanner scanner(db);

      // Show zenity progress bar if available
      QProcess zenity;
      bool useZenity = QProcess::execute("which", {"zenity"}) == 0;
      if (useZenity) {
        zenity.start("zenity", {"--progress", "--pulsate",
                                "--title", "Entropy-AV",
                                "--text", "Scanning " + path + "...",
                                "--auto-close",
                                "--no-cancel"});
      }

      int totalThreats = 0;

      QObject::connect(&scanner, &Scanner::virusFound, [&totalThreats](const QString &fp,
          const QString &name, const QString &src) {
        printf("THREAT: %s | %s | %s\n",
               qPrintable(fp), qPrintable(name), qPrintable(src));
        totalThreats++;
      });

      QObject::connect(&scanner, &Scanner::scanComplete, [&path, &totalThreats, &zenity, useZenity](int total, int threats) {
        printf("SCAN COMPLETE: %d files, %d threats\n", total, threats);

        if (useZenity && zenity.state() != QProcess::NotRunning) {
          zenity.kill();
          zenity.waitForFinished(3000);
        }

        // Desktop notification via notify-send
        QString urgency = threats > 0 ? "critical" : "normal";
        QString summary = threats > 0
            ? QString("Entropy-AV: %1 threats found").arg(threats)
            : "Entropy-AV: Scan complete - no threats";
        QString body = threats > 0
            ? QString("Scanned %1 files, found %2 threats in %3")
                  .arg(total).arg(threats).arg(path)
            : QString("Scanned %1 files in %2 - system is clean")
                  .arg(total).arg(path);
        QProcess::execute("notify-send", {
            "--urgency", urgency,
            "--app-name", "Entropy-AV",
            "--icon", "dialog-warning",
            summary, body
        });

        QTimer::singleShot(0, qApp, &QCoreApplication::quit);
      });

      // Defer scan start so event loop runs first
      QTimer::singleShot(0, [&scanner, &path]() {
        scanner.scanPath(path, true);
      });
      return app.exec();
    }

    if (arg1 == "--sandbox-file") {
      QCoreApplication app(argc, argv);
      app.setApplicationName("Entropy-AV");
      app.setOrganizationName("Entropy-AV");
      Sandbox sandbox;
      SandboxReport r = sandbox.analyzeSync(path);
      printf("SANDBOX REPORT: %s\n", qPrintable(r.summary()));
      return 0;
    }
  }

  QApplication app(argc, argv);
  app.setApplicationName("Entropy-AV");
  app.setOrganizationName("Entropy-AV");

  if (argc > 1 && QString(argv[1]) == "--native-host") {
      NativeMessagingHost host;
      return host.run();
  }

  if (argc > 2) {
    QString arg1 = QString(argv[1]);
    QString path = QString(argv[2]);

    if (arg1 == "--scan-file") {
      QCoreApplication app(argc, argv);
      QString appDataPath =
          QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
      QString dbPath = appDataPath + "/db";
      SignatureDatabase db;
      db.loadFromDir(dbPath);
      Scanner scanner(db);

      QObject::connect(&scanner, &Scanner::virusFound, [](const QString &fp,
          const QString &name, const QString &src) {
        printf("THREAT: %s | %s | %s\n",
               qPrintable(fp), qPrintable(name), qPrintable(src));
      });

      QObject::connect(&scanner, &Scanner::scanComplete, [](int total, int threats) {
        printf("SCAN COMPLETE: %d files, %d threats\n", total, threats);
        qApp->quit();
      });

      scanner.scanPath(path, true);
      return app.exec();
    }

    if (arg1 == "--sandbox-file") {
      QCoreApplication app(argc, argv);
      puts("DEBUG: creating sandbox");
      Sandbox sandbox;
      puts("DEBUG: analyzing");
      SandboxReport r = sandbox.analyzeSync(path);
      puts("DEBUG: got report, printing");
      printf("SANDBOX REPORT: %s\n", qPrintable(r.summary()));
      puts("DEBUG: returning");
      return 0;
    }
  }

  // Determine standard app data location for the database
  QString appDataPath =
      QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
  QDir().mkpath(appDataPath);
  QString dbPath = appDataPath + "/db";
  QDir().mkpath(dbPath);

  // Single Instance Protection
  QString lockPath = QDir::tempPath() + "/EntropyAV.lock";
  QLockFile lockFile(lockPath);
  if (!lockFile.tryLock(100)) {
    StyledDialog::warning(nullptr, "EntropyAV",
                          "Another instance is already running.");
    return 0;
  }

  app.setQuitOnLastWindowClosed(false);

  // Initialize history database (quick operation)
  ScanHistoryManager::instance().initialize();

  // Create MainWindow first for faster UI display
  SignatureDatabase &db = SignatureDatabase::instance();
  MainWindow window(db);
  window.show();

  // Start automatic database updates if enabled (deferred 2 min after startup,
  // runs silently in background — no progress dialog or tray notification)
  QTimer::singleShot(120000, [&window]() {
    if (SettingsManager::instance().getAutoUpdateEnabled()) {
      int hours = SettingsManager::instance().getAutoUpdateIntervalHours();
      QStringList mirrors =
          SettingsManager::instance().getValue("mirrors").toStringList();
      if (!mirrors.isEmpty())
        UpdateManager::instance().setMirrors(mirrors);
      window.setSilentUpdate(true);
      UpdateManager::instance().startAutoUpdate(hours * 3600000);
    }
  });

  // Show window early for perceived performance
  // Heavy operations will run after window is visible

  TrayIcon tray(&window);
  window.setTrayIconWrapper(&tray);
  QObject::connect(&window, &MainWindow::requestNotification, &tray,
                   &TrayIcon::showMessage);

  // Tray update actions
  QObject::connect(&tray, &TrayIcon::updateOnlineRequested, []() {
    UpdateManager::instance().checkAndUpdate();
  });
  QObject::connect(&tray, &TrayIcon::updateLocalRequested, [&window]() {
    QString path = QFileDialog::getOpenFileName(
        &window, QObject::tr("Select CVD Database File"),
        QString(), QObject::tr("CVD Files (*.cvd *.cld);;All Files (*)"));
    if (!path.isEmpty())
      UpdateManager::instance().updateFromLocalFile(path);
  });

  DeviceMonitor monitor;

  // Defer database loading — runs in background thread, UI stays responsive
  QTimer::singleShot(100, [&window, &db, dbPath]() {
    window.addLog(QObject::tr("📂 Loading signature database..."));
    QFuture<int> future = db.loadFromDirAsync(dbPath);
    auto *watcher = new QFutureWatcher<int>(&window);
    QObject::connect(watcher, &QFutureWatcher<int>::finished, [&window, &db, dbPath, watcher]() {
      int localCount = watcher->result();
      int cloudCount = CloudSignatureManager::instance().count();
      int totalCount = localCount + cloudCount;
      if (localCount == 0)
        window.addLog(QString("No virus signatures found in '%1'").arg(dbPath));
      else
        window.addLog(QString("Loaded %1 local + %2 cloud = %3 total signatures")
                          .arg(localCount).arg(cloudCount).arg(totalCount));
      window.onDatabaseChanged();
      watcher->deleteLater();
    });
    watcher->setFuture(future);
  });

  // Start MalwareBazaar feed (deferred 30s, then every 6h)
  QTimer::singleShot(30000, []() {
    CloudSignatureManager::instance().startPeriodicFeed(21600000);
  });

  // Start malicious IP feed (deferred 45s, then every 6h)
  QTimer::singleShot(45000, []() {
    CloudSignatureManager::instance().startIpFeed(21600000);
  });

  // Integrity baseline — scan on first run, verify every 4h
  QTimer::singleShot(5000, [&window]() {
    IntegrityBaseline &ib = IntegrityBaseline::instance();
    if (ib.baselineCount() == 0) {
      ib.scanBaseline();
      window.addLog(QObject::tr("🔐 Integrity baseline created: %1 binaries")
                        .arg(ib.baselineCount()));
    } else {
      ib.verifyIntegrity();
    }
    ib.startPeriodicVerification(14400000); // every 4 hours
  });

  Scanner avScanner(db);
  QThread scanThread;
  avScanner.moveToThread(&scanThread);
  scanThread.start();

  // Real-Time Protection
  RealTimeProtector rtProtector(avScanner);

  // Connect real-time protection signals
  QObject::connect(
      &rtProtector, &RealTimeProtector::threatBlocked, &window,
      [&window, &tray](const QString &path, const QString &threat) {
        window.addLog(
            QString("⚠️ THREAT BLOCKED: %1 (%2)").arg(threat).arg(path));
        tray.showMessage("Threat Blocked",
                         QString("File: %1\nThreat: %2").arg(path).arg(threat),
                         QSystemTrayIcon::Critical);
      });

  QObject::connect(&rtProtector, &RealTimeProtector::scanningFile, &window,
                   [&window](const QString &path) {
                     window.addLog(QString("🔍 Scanning: %1").arg(path));
                     window.addRealTimeActivity(1);
                   });

  // Defer real-time protection start to avoid blocking UI
  QTimer::singleShot(500, [&rtProtector, &window]() {
    if (SettingsManager::instance().getRealTimeProtectionEnabled()) {
      if (rtProtector.start()) {
        if (rtProtector.isPermissionMode())
          window.addLog("✅ Real-time file protection started (blocking mode).");
        else
          window.addLog("⚠️ Real-time file protection started (notification-only). Run: sudo setcap cap_sys_admin=+ep " + QCoreApplication::applicationFilePath() + " for blocking mode.");
      } else {
        window.addLog("❌ Failed to start real-time file protection!");
      }
    }
  });

  // Real-Time Process Monitoring - deferred start
  ProcessMonitor procMonitor;
  QObject::connect(
      &procMonitor, &ProcessMonitor::processStarted, &window,
      [&avScanner](int pid, const QString &path) {
        if (SettingsManager::instance().getProcessMonitoringEnabled()) {
          QMetaObject::invokeMethod(&avScanner, "scanProcess", Q_ARG(int, pid),
                                    Q_ARG(QString, path));
        }
      });

  // Handle process threats found by scanner
  QObject::connect(
      &avScanner, &Scanner::processThreatFound, &window,
      [&window, &tray](int pid, const QString &path, const QString &threat) {
        window.addLog(QString("🔥 PROCESS THREAT: %1 (PID: %2) - %3")
                          .arg(path)
                          .arg(pid)
                          .arg(threat));

        if (SettingsManager::instance().getAutoTerminateProcesses()) {
          if (ProcessMonitor::terminateProcess(pid)) {
            window.addLog(
                QString("✅ Process %1 terminated successfully.").arg(pid));
            tray.showMessage(
                "Threat Terminated",
                QString("Malicious process stopped:\n%1").arg(path),
                QSystemTrayIcon::Critical);
          } else {
            window.addLog(
                QString("❌ Failed to terminate process %1!").arg(pid));
          }
        } else {
          window.addLog(
              QString("🛡️ Threat detected but auto-termination is disabled."));
          tray.showMessage(
              "Threat Detected",
              QString("Malicious process identified (auto-terminate OFF):\n%1")
                  .arg(path),
              QSystemTrayIcon::Warning);
        }
      });

  // Defer process monitor start
  QTimer::singleShot(800, [&procMonitor, &window]() {
    window.addLog(QObject::tr("Starting process monitoring... (establishing baseline)"));
    if (procMonitor.start()) {
      window.addLog(QObject::tr("Process monitoring active — scanning new processes only."));
    }
  });

  // Port scan detection - monitor /proc/net/tcp for SYN_RECV bursts
  PortScanDetector portScanDetector;
  QObject::connect(&portScanDetector, &PortScanDetector::portScanDetected,
                   &window, [&window](const ScanAlert &alert) {
    window.addLog(QString("🔍 PORT SCAN DETECTED from %1 → %2 ports in %3s")
                     .arg(alert.sourceIp)
                     .arg(alert.targetPortCount)
                     .arg(alert.firstSeen.secsTo(alert.lastSeen)));
    window.checkSystemHealth();
  });
  QTimer::singleShot(3000, [&portScanDetector]() {
    portScanDetector.start(1500);
  });

  // ARP monitor - detect ARP spoofing and network changes
  ArpMonitor arpMonitor;
  QObject::connect(&arpMonitor, &ArpMonitor::arpChangeDetected,
                   &window, [&window](const ArpChange &change) {
    QString typeStr;
    switch (change.type) {
    case ArpChange::NewEntry:     typeStr = "New ARP entry"; break;
    case ArpChange::MacChanged:   typeStr = "ARP MAC CHANGE"; break;
    case ArpChange::EntryRemoved: typeStr = "ARP entry removed"; break;
    case ArpChange::DuplicateIp:  typeStr = "DUPLICATE IP IN ARP"; break;
    }
    window.addLog(QString("🌐 %1: %2 → %3").arg(typeStr, change.ip, change.mac));
    if (change.type == ArpChange::MacChanged || change.type == ArpChange::DuplicateIp)
      window.checkSystemHealth();
  });
  QTimer::singleShot(3500, [&arpMonitor]() {
    arpMonitor.start(5000);
  });

  // Connect NetworkMonitor anomaly signals
  QObject::connect(&NetworkMonitor::instance(), &NetworkMonitor::anomalyDetected,
                   &window, [&window](const AnomalyAlert &alert) {
    QString typeStr;
    switch (alert.type) {
    case AnomalyAlert::UnexpectedProcess: typeStr = "UNEXPECTED PROCESS"; break;
    case AnomalyAlert::UnknownRemoteIp:   typeStr = "NEW REMOTE IP"; break;
    case AnomalyAlert::ExcessiveConnections: typeStr = "EXCESSIVE CONNECTIONS"; break;
    case AnomalyAlert::SuspiciousPort:    typeStr = "SUSPICIOUS PORT"; break;
    }
    window.addLog(QString("🔴 NETWORK ANOMALY [%1]: %2").arg(typeStr, alert.description));
    window.checkSystemHealth();
  });

  // Connect Scanner progress signals to MainWindow slots
  QObject::connect(&avScanner, &Scanner::scanStarted, &window,
                   &MainWindow::onScanStarted);
  QObject::connect(&avScanner, &Scanner::progress, &window,
                   &MainWindow::onScanProgress);
  QObject::connect(&avScanner, &Scanner::scanComplete, &window,
                   &MainWindow::onScanComplete);
  QObject::connect(&avScanner, &Scanner::virusFound, &window,
                   &MainWindow::onScannerVirusFound);
  QObject::connect(&avScanner, &Scanner::heuristicThreatFound, &window,
                   &MainWindow::onHeuristicThreatFound);
  QObject::connect(&avScanner, &Scanner::processScanned, &window,
                   &MainWindow::onProcessScanned);

  QObject::connect(&avScanner, &Scanner::fileScanned, &window,
                   &MainWindow::onFileScanned);

  // Cloud results that arrive after scan completes → log + dashboard + tray
  QObject::connect(&avScanner, &Scanner::cloudResultReady, &window,
                   [&window, &tray](const QString &fp, const QString &name,
                                    const QString &source) {
                     window.addLog(QString("CLOUD THREAT [%1]: %2 - %3")
                                      .arg(source).arg(name).arg(fp));
                     window.checkSystemHealth();
                     tray.showMessage("Cloud Threat Detected",
                                      QString("%1 (%2)").arg(name).arg(source),
                                      QSystemTrayIcon::Critical);
                   });

  // Hash triangulation results → log + update shield
  QObject::connect(&CloudSignatureManager::instance(),
                   &CloudSignatureManager::hashTriangulated, &window,
                   [&window](const QString &hash, const QString &threatName,
                              int sourceCount, const QStringList &sources,
                              const QString &filePath, int pid) {
                     if (sourceCount > 0) {
                       window.addLog(
                           QString("🔍 TRIANGULATED [%1/%3 sources: %2]: %4 - %5")
                               .arg(sourceCount)
                               .arg(sources.join(", "))
                               .arg(3)
                               .arg(threatName)
                               .arg(filePath));
                       window.checkSystemHealth();
                     } else {
                       window.addLog(
                           QString("🔍 TRIANGULATED: No cloud source confirmed %1")
                               .arg(filePath));
                     }
                    });

  // Integrity baseline violations → log
  QObject::connect(&IntegrityBaseline::instance(),
                   &IntegrityBaseline::integrityViolation, &window,
                   [&window](const QString &path, const QString &expected,
                              const QString &actual) {
                     window.addLog(
                         QString("🔴 INTEGRITY VIOLATION: %1\n  "
                                 "Expected: %2\n  Actual: %3")
                             .arg(path, expected.left(16) + "...",
                                  actual.left(16) + "..."));
                     window.checkSystemHealth();
                   });

  // Scan queue to serialize scans and avoid CPU saturation
  struct QueuedScan {
    int type;
    QString path;
  };
  QQueue<QueuedScan> scanQueue;
  QMutex scanQueueMutex;
  QAtomicInt scanInProgress{0};

  std::function<void()> startNextScan;
  startNextScan = [&avScanner, &window, &scanQueue, &scanQueueMutex, &scanInProgress, &startNextScan]() {
    QueuedScan next;
    {
      QMutexLocker lock(&scanQueueMutex);
      if (scanQueue.isEmpty()) {
        scanInProgress.storeRelaxed(0);
        return;
      }
      next = scanQueue.dequeue();
    }
    scanInProgress.storeRelaxed(1);

    QMetaObject::invokeMethod(&window, "setBatchProcessScan",
                              Q_ARG(bool, next.type == 4));

    if (next.type == 4) {
      QMetaObject::invokeMethod(&avScanner, "scanAllProcesses");
      return;
    }

    bool recursive = (next.type == 2 || next.type == 3);
    QMetaObject::invokeMethod(&avScanner, "scanPath",
                              Q_ARG(QString, next.path),
                              Q_ARG(bool, recursive));
  };

  // When scan completes naturally, process queue
  QObject::connect(&avScanner, &Scanner::scanComplete, &window,
                   [&startNextScan](int, int) {
    startNextScan();
  });

  QObject::connect(&avScanner, &Scanner::scanCancelled, &window,
                   [&window, &startNextScan]() {
                     window.addLog(QObject::tr("Scan cancelled by user."));
                     window.onScanCancelled();
                     startNextScan();
                   });

  QObject::connect(&window, &MainWindow::cancelScanRequested, &avScanner,
                   &Scanner::stop, Qt::DirectConnection);
  QObject::connect(&window, &MainWindow::pauseScanRequested, &avScanner,
                   &Scanner::pause, Qt::DirectConnection);
  QObject::connect(&window, &MainWindow::resumeScanRequested, &avScanner,
                   &Scanner::resume, Qt::DirectConnection);

  QObject::connect(
      &window, &MainWindow::scanRequested, &avScanner,
      [&window, &scanQueue, &scanQueueMutex, &scanInProgress, &startNextScan](int type, const QString &path) {
        if (path.isEmpty())
          return;

        {
          QMutexLocker lock(&scanQueueMutex);
          scanQueue.enqueue({type, path});
        }

        if (type == 4) {
          window.addLog(QObject::tr("Process scan queued."));
          if (!scanInProgress.loadRelaxed()) {
            startNextScan();
          }
          return;
        }

        window.addLog(QObject::tr("Scan queued: %1 (type %2)").arg(path).arg(type));
        if (!scanInProgress.loadRelaxed()) {
          startNextScan();
        }
      });

  // Single-instance IPC server for right-click → dashboard
  QLocalServer ipcServer;
  QLocalServer::removeServer(IPC_PIPE);
  if (ipcServer.listen(IPC_PIPE)) {
    QObject::connect(&ipcServer, &QLocalServer::newConnection,
                     [&ipcServer, &window, &scanQueue, &scanQueueMutex, &scanInProgress,
                      &startNextScan]() {
                       QLocalSocket *client = ipcServer.nextPendingConnection();
                       if (!client) return;

                       // Per-connection buffer to handle message fragmentation
                       auto buf = std::make_shared<QByteArray>();
                       QObject::connect(
                           client, &QLocalSocket::readyRead,
                           [client, buf, &window, &scanQueue, &scanQueueMutex,
                            &scanInProgress, &startNextScan]() {
                             buf->append(client->readAll());
                             // Process complete newline-terminated messages
                             while (true) {
                               int idx = buf->indexOf('\n');
                               if (idx < 0) break;
                               QByteArray line = buf->left(idx);
                               buf->remove(0, idx + 1);
                               QString msg = QString::fromUtf8(line).trimmed();
                               if (!msg.startsWith("scan:"))
                                 continue;
                               QString path = msg.mid(5);
                               QMetaObject::invokeMethod(
                                   &window, [&window, path]() {
                                     window.addLog(
                                         QObject::tr("Scan from file manager: %1").arg(path));
                                   });
                               {
                                 QMutexLocker lock(&scanQueueMutex);
                                 scanQueue.enqueue({1, path});
                               }
                               if (!scanInProgress.loadRelaxed())
                                 startNextScan();
                             }
                           });
                       QObject::connect(client, &QLocalSocket::disconnected,
                                        [client]() {
                                          client->deleteLater();
                                        });
                     });
    window.addLog("Single-instance IPC ready.");
  }

  QuarantineManager quarantine;

  // Removed auto-quarantine logic.
  // Threats are now collected by MainWindow and presented to user.

  monitor.setOnDeviceAdded(
      [&window, &tray, &rtProtector, &avScanner](std::string node) {
        // We still prompt the user. The prompt logic is in MainWindow.
        // We just notify the window that a device was added.
        onDeviceAdded(&window, &tray, &rtProtector, node);
      });

  monitor.setOnDeviceRemoved([&window, &tray, &rtProtector](std::string node) {
    onDeviceRemoved(&window, &tray, &rtProtector, node);
  });

  if (monitor.start()) {
    window.addLog("Monitor started. Waiting for USB devices...");
  } else {
    window.addLog("Failed to start device monitor!");
  }

  int execResult = app.exec();
  scanThread.quit();
  scanThread.wait();
  return execResult;
}
