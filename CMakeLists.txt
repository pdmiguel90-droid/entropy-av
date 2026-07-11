cmake_minimum_required(VERSION 3.16)

project(ENTROPY-AV VERSION 1.2.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOUIC_SEARCH_PATHS forms src/gui include)

# Find Qt6
find_package(Qt6 REQUIRED COMPONENTS Widgets Network Sql DBus Svg Concurrent)

# Find system libraries (udev for Linux)
if(UNIX AND NOT APPLE)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(UDEV REQUIRED libudev)
endif()

# Include directories
include_directories(include)

# Source and Header files
set(PROJECT_FILES
    src/main.cpp
    src/Sandbox.cpp
    src/AhoCorasick.cpp
    src/DeviceMonitor.cpp
    src/RealTimeProtector.cpp
    src/ProcessMonitor.cpp
    src/SignatureDatabase.cpp
    src/Scanner.cpp
    src/UpdateManager.cpp
    src/QuarantineManager.cpp
    src/SettingsManager.cpp
    src/ScanHistoryManager.cpp
    src/ThemeManager.cpp
    src/CVDExtractor.cpp
    src/CloudScanner.cpp
    src/WhitelistManager.cpp
    src/ProcessKnowledgeBase.cpp
    src/CloudSignatureManager.cpp
    src/NotificationManager.cpp
    src/NetworkMonitor.cpp
    src/PortScanDetector.cpp
    src/ArpMonitor.cpp
    src/StyledDialog.cpp
    src/NativeMessagingHost.cpp
    src/HeuristicLearner.cpp
    src/IntegrityBaseline.cpp
    
    # Headers
    include/DeviceMonitor.hpp
    include/RealTimeProtector.hpp
    include/ProcessMonitor.hpp
    include/MainWindow.hpp
    include/TrayIcon.hpp
    include/SignatureDatabase.hpp
    include/Scanner.hpp
    include/UpdateManager.hpp
    include/QuarantineManager.hpp
    include/SettingsManager.hpp
    include/ScanHistoryManager.hpp
    include/ThemeManager.hpp
    include/CVDExtractor.hpp
    include/AhoCorasick.hpp
    include/BannerWidget.hpp
    include/CloudScanner.hpp
    include/WhitelistManager.hpp
    include/ProcessKnowledgeBase.hpp
    include/CloudSignatureManager.hpp
    include/NotificationManager.hpp
    include/NetworkMonitor.hpp
    include/PortScanDetector.hpp
    include/ArpMonitor.hpp
    include/StyledDialog.hpp
    include/Sandbox.hpp
    include/NativeMessagingHost.hpp
    include/ScanPromptDialog.hpp
    include/HeuristicLearner.hpp
    include/IntegrityBaseline.hpp
    include/DashboardPage.hpp
    include/DashboardWidget.hpp
    include/ScanDashboardPage.hpp
    include/ScannerPage.hpp
    include/ProtectionPage.hpp
    include/ToolsPage.hpp
    include/SettingsPage.hpp
    include/AboutPage.hpp
    include/SandboxPage.hpp
    include/ScanSummaryDialog.hpp
    include/ScanResultDialog.hpp
    include/DetailDialog.hpp
    include/NetworkPage.hpp

    # GUI Sources
    src/gui/BannerWidget.cpp
    src/gui/TerminalBox.cpp
    src/gui/TerminalProgress.cpp
    src/gui/MainWindow.cpp
    src/gui/TrayIcon.cpp
    src/gui/ScanPromptDialog.cpp
    src/gui/DashboardPage.cpp
    src/gui/DashboardWidget.cpp
    src/gui/ScanDashboardPage.cpp
    src/gui/ScannerPage.cpp
    src/gui/ProtectionPage.cpp
    src/gui/ToolsPage.cpp
    src/gui/SettingsPage.cpp
    src/gui/AboutPage.cpp
    src/gui/ScanSummaryDialog.cpp
    src/gui/ScanResultDialog.cpp
    src/gui/DetailDialog.cpp
    src/gui/SandboxPage.cpp
    src/gui/NetworkPage.cpp
    
    # Headers
    include/TerminalBox.hpp
    include/TerminalProgress.hpp

    # UI Forms
    forms/MainWindow.ui
    forms/DashboardPage.ui
    forms/ScannerPage.ui
    forms/ProtectionPage.ui
    forms/ToolsPage.ui
    forms/SettingsPage.ui
    forms/AboutPage.ui
    forms/SandboxPage.ui
    forms/NetworkPage.ui
    
    # Resources
    resources.qrc
)

# Executable
add_executable(entropy-av ${PROJECT_FILES})

# Pass version to code
target_compile_definitions(entropy-av PRIVATE APP_VERSION="${PROJECT_VERSION}")

# Link libraries
target_link_libraries(entropy-av PRIVATE
    Qt6::Widgets
    Qt6::Network
    Qt6::DBus
    Qt6::Sql
    Qt6::Svg
    Qt6::Concurrent
)

if(UNIX AND NOT APPLE)
    target_link_libraries(entropy-av PRIVATE ${UDEV_LIBRARIES})
endif()

install(TARGETS entropy-av DESTINATION bin)
install(FILES entropy-av.desktop DESTINATION share/applications)
install(FILES icons/entropy-av.svg DESTINATION share/icons/hicolor/scalable/apps RENAME entropy-av.svg)
install(FILES icons/entropy-av_64.png DESTINATION share/icons/hicolor/64x64/apps RENAME entropy-av.png)
install(FILES icons/entropy-av.png DESTINATION share/icons/hicolor/256x256/apps RENAME entropy-av.png)

# File manager service menu integration
install(FILES extensions/service_menus/entropy-av-nemo-action.nemo_action
        DESTINATION share/nemo/actions)
install(FILES extensions/service_menus/entropy-av-dolphin-sandbox.desktop
        DESTINATION share/kio/servicemenus)
install(FILES extensions/service_menus/entropy-av-nautilus.sh
        DESTINATION share/nautilus-scripts
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
                   GROUP_READ GROUP_EXECUTE
                   WORLD_READ WORLD_EXECUTE)

# Native messaging host wrapper
install(FILES extensions/host/entropy-av-nmh-wrapper
        DESTINATION lib/entropy-av
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
                   GROUP_READ GROUP_EXECUTE
                   WORLD_READ WORLD_EXECUTE)

# Native messaging host manifest
install(FILES extensions/host/com.entropyav.scanner.json
        DESTINATION share/entropy-av/extensions/host)

# Browser extensions (for system-wide installation via postinst)
install(DIRECTORY extensions/chrome
        DESTINATION share/entropy-av/extensions
        FILES_MATCHING PATTERN "*.json" PATTERN "*.js" PATTERN "*.html"
                       PATTERN "*.css" PATTERN "*.svg" PATTERN "*.png")
install(DIRECTORY extensions/firefox
        DESTINATION share/entropy-av/extensions
        FILES_MATCHING PATTERN "*.json" PATTERN "*.js" PATTERN "*.html"
                       PATTERN "*.css" PATTERN "*.svg" PATTERN "*.png")
install(DIRECTORY extensions/thunderbird
        DESTINATION share/entropy-av/extensions
        FILES_MATCHING PATTERN "*.json" PATTERN "*.js" PATTERN "*.html"
                       PATTERN "*.css" PATTERN "*.svg" PATTERN "*.png")
