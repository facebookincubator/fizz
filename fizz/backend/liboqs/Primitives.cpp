/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#include <fizz/backend/liboqs/Primitives.h>
#include <fizz/fizz-config.h>

#if FIZZ_OQS_HAS_DERAND_AND_SHA3
#include <oqs/sha3.h>
#endif

namespace fizz::liboqs {

#if FIZZ_OQS_HAS_DERAND_AND_SHA3
namespace {

class Sha3 final : public crypto_primitives::Sha3 {
 public:
  Status sha3_256(
      folly::MutableByteRange ret,
      Error& err,
      folly::ByteRange input) const override {
    if (ret.size() != kSha3_256Size) {
      return err.error("SHA3-256: invalid output size");
    }
    OQS_SHA3_sha3_256(ret.data(), input.data(), input.size());
    return Status::Success;
  }

  Status shake256(
      folly::MutableByteRange ret,
      Error& /* err */,
      folly::ByteRange input) const override {
    OQS_SHA3_shake256(ret.data(), ret.size(), input.data(), input.size());
    return Status::Success;
  }
};

} // namespace
#endif

const crypto_primitives::Sha3* sha3() {
#if FIZZ_OQS_HAS_DERAND_AND_SHA3
  static const Sha3 instance;
  return &instance;
#else
  return nullptr;
#endif
}

} // namespace fizz::liboqs
