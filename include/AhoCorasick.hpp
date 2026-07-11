// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef AHOCORASICK_HPP
#define AHOCORASICK_HPP

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>

#include <array>
#include <cstdint>
#include <utility>
#include <vector>

struct ACNode {
  std::int32_t fail = 0;
  std::int32_t outputIdx = -1;
  std::uint8_t childCount = 0;

  static constexpr int INLINE_N = 3;

  union {
    std::pair<unsigned char, std::int32_t> inline_[INLINE_N];
    std::pair<unsigned char, std::int32_t> *heapPtr;
  } storage_;

  std::pair<unsigned char, std::int32_t> &childAt(std::uint8_t i) {
    return (childCount <= INLINE_N) ? storage_.inline_[i]
                                    : storage_.heapPtr[i];
  }
  const std::pair<unsigned char, std::int32_t> &childAt(
      std::uint8_t i) const {
    return (childCount <= INLINE_N) ? storage_.inline_[i]
                                    : storage_.heapPtr[i];
  }

  void addChild(unsigned char key, std::int32_t target) {
    if (childCount < INLINE_N) {
      storage_.inline_[childCount] = {key, target};
    } else if (childCount == INLINE_N) {
      auto *arr =
          new std::pair<unsigned char, std::int32_t>[INLINE_N + 1];
      for (int i = 0; i < INLINE_N; i++)
        arr[i] = storage_.inline_[i];
      arr[INLINE_N] = {key, target};
      storage_.heapPtr = arr;
    } else {
      auto *arr =
          new std::pair<unsigned char, std::int32_t>[childCount + 1];
      for (int i = 0; i < childCount; i++)
        arr[i] = storage_.heapPtr[i];
      arr[childCount] = {key, target};
      delete[] storage_.heapPtr;
      storage_.heapPtr = arr;
    }
    childCount++;
  }

  void release() {
    if (childCount > INLINE_N)
      delete[] storage_.heapPtr;
    childCount = 0;
  }

  ACNode() : storage_{} {}
  ~ACNode() { release(); }

  ACNode(ACNode &&other) noexcept
      : storage_{},
        fail(other.fail),
        outputIdx(other.outputIdx),
        childCount(other.childCount) {
    if (childCount <= INLINE_N) {
      for (int i = 0; i < childCount; i++)
        storage_.inline_[i] = other.storage_.inline_[i];
    } else {
      storage_.heapPtr = other.storage_.heapPtr;
      other.storage_.heapPtr = nullptr;
    }
    other.childCount = 0;
  }

  ACNode &operator=(ACNode &&other) noexcept {
    if (this == &other)
      return *this;
    release();
    childCount = other.childCount;
    fail = other.fail;
    outputIdx = other.outputIdx;
    if (childCount <= INLINE_N) {
      for (int i = 0; i < childCount; i++)
        storage_.inline_[i] = other.storage_.inline_[i];
    } else {
      storage_.heapPtr = other.storage_.heapPtr;
      other.storage_.heapPtr = nullptr;
    }
    other.childCount = 0;
    return *this;
  }

  ACNode(const ACNode &) = delete;
  ACNode &operator=(const ACNode &) = delete;
};

struct LdbSig {
  QString name;
  QString logic;
  QVector<QByteArray> patterns;
};

class AhoCorasick {
public:
  AhoCorasick();
  ~AhoCorasick() = default;
  AhoCorasick(AhoCorasick &&other) noexcept
      : m_rootChildren(other.m_rootChildren),
        m_nodes(std::move(other.m_nodes)),
        m_stringData(std::move(other.m_stringData)),
        m_stringOffsets(std::move(other.m_stringOffsets)),
        m_ldbSignatures(std::move(other.m_ldbSignatures)),
        m_outputCount(other.m_outputCount),
        m_built(other.m_built) {
    other.m_rootChildren.fill(-1);
    other.m_outputCount = 0;
    other.m_built = false;
  }
  AhoCorasick &operator=(AhoCorasick &&other) noexcept {
    if (this == &other) return *this;
    m_rootChildren = other.m_rootChildren;
    m_nodes = std::move(other.m_nodes);
    m_stringData = std::move(other.m_stringData);
    m_stringOffsets = std::move(other.m_stringOffsets);
    m_ldbSignatures = std::move(other.m_ldbSignatures);
    m_outputCount = other.m_outputCount;
    m_built = other.m_built;
    other.m_rootChildren.fill(-1);
    other.m_outputCount = 0;
    other.m_built = false;
    return *this;
  }
  AhoCorasick(const AhoCorasick &) = delete;
  AhoCorasick &operator=(const AhoCorasick &) = delete;
  void addPattern(const QString &name, const QByteArray &pattern);
  void build();
  QStringList search(const QByteArray &text) const;
  void clear();

  void addLdbSignature(const QString &name, const QString &logic,
                       const QVector<QByteArray> &patterns);
  QStringList evaluateLdb(const QByteArray &text) const;

  int patternCount() const { return m_outputCount; }

private:
  int findChild(int node, unsigned char c) const;
  QString getString(int idx) const;

  std::array<int, 256> m_rootChildren;
  std::vector<ACNode> m_nodes;
  std::vector<char> m_stringData;
  std::vector<int> m_stringOffsets;
  QVector<LdbSig> m_ldbSignatures;
  int m_outputCount = 0;
  bool m_built = false;
};

#endif
