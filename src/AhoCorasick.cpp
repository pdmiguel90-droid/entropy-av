// SPDX-License-Identifier: GPL-3.0-or-later

#include "AhoCorasick.hpp"
#include <QDebug>
#include <QSet>

#include <deque>

AhoCorasick::AhoCorasick() {
  m_rootChildren.fill(-1);
  m_nodes.resize(1);
}

void AhoCorasick::clear() {
  m_rootChildren.fill(-1);
  m_nodes.clear();
  m_nodes.resize(1);
  m_stringData.clear();
  m_stringOffsets.clear();
  m_ldbSignatures.clear();
  m_outputCount = 0;
  m_built = false;
}

QString AhoCorasick::getString(int idx) const {
  return QString::fromUtf8(m_stringData.data() + m_stringOffsets[idx]);
}

int AhoCorasick::findChild(int node, unsigned char c) const {
  if (node == 0)
    return m_rootChildren[c];
  const auto &n = m_nodes[node];
  for (std::uint8_t i = 0; i < n.childCount; i++) {
    if (n.childAt(i).first == c)
      return n.childAt(i).second;
  }
  return -1;
}

void AhoCorasick::addPattern(const QString &name, const QByteArray &pattern) {
  if (pattern.isEmpty())
    return;
  m_built = false;

  QByteArray utf8 = name.toUtf8();
  int nameIdx = m_stringOffsets.size();
  m_stringOffsets.push_back(m_stringData.size());
  m_stringData.insert(m_stringData.end(), utf8.constData(),
                      utf8.constData() + utf8.size() + 1);

  int node = 0;
  for (char c : pattern) {
    unsigned char uc = static_cast<unsigned char>(c);
    int child = findChild(node, uc);
    if (child == -1) {
      child = m_nodes.size();
      m_nodes.resize(child + 1);
      if (node == 0) {
        m_rootChildren[uc] = child;
      } else {
        m_nodes[node].addChild(uc, child);
      }
    }
    node = child;
  }
  m_nodes[node].outputIdx = nameIdx;
  m_outputCount++;
}

void AhoCorasick::addLdbSignature(const QString &name, const QString &logic,
                                   const QVector<QByteArray> &patterns) {
  LdbSig sig;
  sig.name = name;
  sig.logic = logic;
  sig.patterns = patterns;
  for (int i = 0; i < patterns.size(); i++) {
    addPattern(QString("\x01LDB\t%1\t%2").arg(m_ldbSignatures.size()).arg(i),
               patterns[i]);
  }
  m_ldbSignatures.append(sig);
}

void AhoCorasick::build() {
  if (m_built)
    return;
  std::deque<int> q;

  for (int c = 0; c < 256; c++) {
    int child = m_rootChildren[c];
    if (child != -1) {
      m_nodes[child].fail = 0;
      q.push_back(child);
    }
  }

  while (!q.empty()) {
    int v = q.front();
    q.pop_front();
    for (std::uint8_t i = 0; i < m_nodes[v].childCount; i++) {
      unsigned char c = m_nodes[v].childAt(i).first;
      int child = m_nodes[v].childAt(i).second;
      int f = m_nodes[v].fail;
      while (f != 0) {
        int fc = findChild(f, c);
        if (fc != -1) {
          if (fc != child)
            f = fc;
          break;
        }
        f = m_nodes[f].fail;
      }
      m_nodes[child].fail = f;
      if (m_nodes[child].outputIdx == -1)
        m_nodes[child].outputIdx = m_nodes[f].outputIdx;
      q.push_back(child);
    }
  }
  m_built = true;
}

QStringList AhoCorasick::search(const QByteArray &text) const {
  if (!m_built || m_nodes.empty())
    return {};
  QSet<QString> found;
  int node = 0;
  for (char c : text) {
    unsigned char uc = static_cast<unsigned char>(c);
    while (node != 0 && findChild(node, uc) == -1)
      node = m_nodes[node].fail;
    int child = findChild(node, uc);
    if (child != -1)
      node = child;
    if (m_nodes[node].outputIdx != -1)
      found.insert(getString(m_nodes[node].outputIdx));
  }
  return QStringList(found.begin(), found.end());
}

QStringList AhoCorasick::evaluateLdb(const QByteArray &text) const {
  if (m_ldbSignatures.isEmpty())
    return {};

  QStringList acMatches = search(text);
  QSet<QString> matchSet(acMatches.begin(), acMatches.end());
  QStringList ldbResults;

  for (int si = 0; si < m_ldbSignatures.size(); si++) {
    const auto &ldb = m_ldbSignatures[si];
    bool allHave = true;
    for (int i = 0; i < ldb.patterns.size(); i++) {
      QString key = QString("\x01LDB\t%1\t%2").arg(si).arg(i);
      if (!matchSet.contains(key)) {
        allHave = false;
        break;
      }
    }
    if (allHave)
      ldbResults.append(ldb.name);
  }
  return ldbResults;
}
