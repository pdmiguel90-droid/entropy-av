// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef CVDEXTRACTOR_HPP
#define CVDEXTRACTOR_HPP

#include <QByteArray>
#include <QString>
#include <cstdint>

class CVDExtractor {
public:
  CVDExtractor();

  bool extractCVD(const QString &cvdPath, const QString &outputDir);

  uint32_t version() const { return m_version; }
  uint32_t sigCount() const { return m_sigCount; }
  QString getLastError() const { return lastError; }

private:
  struct CVDHeader {
    char magic[12];
    uint32_t version;
    uint32_t sigCount;
    uint32_t functionalityLevel;
    char md5[32];
    char signature[256];
    char builder[32];
    uint32_t stime;
  } __attribute__((packed));

  bool validateHeader(const CVDHeader &header);
  bool extractTarGz(const QByteArray &data, const QString &outputDir);
  bool extractWithSigtool(const QString &cvdPath, const QString &outputDir);

  uint32_t m_version = 0;
  uint32_t m_sigCount = 0;
  QString lastError;
};

#endif
