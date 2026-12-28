/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <fizz/util/Status.h>
#include <folly/Range.h>

namespace fizz::crypto_primitives {

/**
 * Interface for SHA3-256 and SHAKE256, defined by FIPS 202.
 *
 * SHA3-256 hashes input into a fixed 32-byte output. SHAKE256 produces
 * output of the length requested by the caller.
 *
 * Implementations must support concurrent calls on the same instance.
 */
class Sha3 {
 public:
  static constexpr size_t kSha3_256Size = 32;

  virtual ~Sha3() = default;

  // `ret` must be exactly kSha3_256Size bytes.
  virtual Status sha3_256(
      folly::MutableByteRange ret,
      Error& err,
      folly::ByteRange input) const = 0;

  // Output length is specified by `ret.size()` bytes.
  virtual Status shake256(
      folly::MutableByteRange ret,
      Error& err,
      folly::ByteRange input) const = 0;
};

} // namespace fizz::crypto_primitives
