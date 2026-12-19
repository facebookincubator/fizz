/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <fizz/fizz-config.h>

#if FIZZ_OQS_HAS_DERAND_AND_SHA3

#include <fizz/util/Status.h>
#include <folly/Optional.h>
#include <folly/Range.h>
#include <folly/io/IOBuf.h>

#include <array>
#include <memory>

struct OQS_KEM;

namespace fizz::liboqs {

/**
 * ML-KEM-768 (FIPS 203) backed by liboqs.
 *
 * Exposes the KEM operations directly, including deterministic entry points
 * used by composite KEMs such as X-Wing and published test vectors.
 */
class MLKEM768 {
 public:
  static constexpr size_t kPublicKeySize = 1184;
  static constexpr size_t kSecretKeySize = 2400;
  static constexpr size_t kCiphertextSize = 1088;
  static constexpr size_t kSharedSecretSize = 32;
  // `d || z` of FIPS 203 ML-KEM.KeyGen_internal.
  static constexpr size_t kKeyGenSeedSize = 64;
  // `m` of FIPS 203 ML-KEM.Encaps_internal.
  static constexpr size_t kEncapsSeedSize = 32;

  using PublicKey = std::array<uint8_t, kPublicKeySize>;
  using Ciphertext = std::array<uint8_t, kCiphertextSize>;

  // The backing allocation is cleansed when its last IOBuf clone is released.
  using SecureBuffer = std::unique_ptr<folly::IOBuf>;
  using SecretKey = SecureBuffer;
  using SharedSecret = SecureBuffer;

  static Status create(std::unique_ptr<MLKEM768>& ret, Error& err);

  /**
   * Deterministically derives a key pair from a 64-byte seed.
   */
  Status keyGenFromSeed(
      PublicKey& publicKey,
      SecretKey& secretKey,
      Error& err,
      folly::ByteRange seed) const;

  /**
   * Encapsulates a fresh shared secret to `publicKey`. The randomness comes
   * from `seed` (32 bytes) if given, otherwise from the system RNG. Only
   * known-answer tests should pass a seed.
   */
  Status encaps(
      Ciphertext& ciphertext,
      SharedSecret& sharedSecret,
      Error& err,
      folly::ByteRange publicKey,
      folly::Optional<folly::ByteRange> seed = folly::none) const;

  /**
   * Recovers the shared secret from `ciphertext`. As specified by FIPS 203, an
   * invalid ciphertext yields an unrelated pseudorandom secret (implicit
   * rejection) rather than an error.
   */
  Status decaps(
      SharedSecret& sharedSecret,
      Error& err,
      folly::ByteRange secretKey,
      folly::ByteRange ciphertext) const;

 private:
  struct KemDeleter {
    void operator()(OQS_KEM* kem) const;
  };

  explicit MLKEM768(std::unique_ptr<OQS_KEM, KemDeleter> kem)
      : kem_{std::move(kem)} {}

  std::unique_ptr<OQS_KEM, KemDeleter> kem_;
};

} // namespace fizz::liboqs

#endif
