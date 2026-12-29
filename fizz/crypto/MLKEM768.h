/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <fizz/util/Status.h>
#include <folly/Optional.h>
#include <folly/Range.h>
#include <folly/io/IOBuf.h>

#include <array>
#include <memory>

namespace fizz::crypto_primitives {

/**
 * Interface for MLKEM768 key generation, encapsulation and
 * decapsulation, as defined by FIPS 203.
 *
 * A sender encapsulates to the receiver's public key to produce a ciphertext
 * and a 32-byte shared secret. The receiver uses its secret key and that
 * ciphertext to recover the same shared secret.
 *
 * Implementations must allow concurrent calls on the same instance.
 */
class MLKEM768 {
 public:
  static constexpr size_t kPublicKeySize = 1184;
  static constexpr size_t kSecretKeySize = 2400;
  static constexpr size_t kCiphertextSize = 1088;
  static constexpr size_t kSharedSecretSize = 32;
  // `d || z` of ML-KEM.KeyGen_internal.
  static constexpr size_t kKeyGenSeedSize = 64;
  // `m` of ML-KEM.Encaps_internal.
  static constexpr size_t kEncapsSeedSize = 32;

  using PublicKey = std::array<uint8_t, kPublicKeySize>;
  using Ciphertext = std::array<uint8_t, kCiphertextSize>;
  using SecureBuffer = std::unique_ptr<folly::IOBuf>;
  using SecretKey = SecureBuffer;
  using SharedSecret = SecureBuffer;

  virtual ~MLKEM768() = default;

  /**
   * Derives a key pair from the 64-byte seed `d || z`. The same seed produces
   * the same key pair. Updates output params {publicKey, secretKey}.
   *
   * Rejects seeds of the wrong size.
   */
  virtual Status keyGenFromSeed(
      PublicKey& publicKey,
      SecretKey& secretKey,
      Error& err,
      folly::ByteRange seed) const = 0;

  /**
   * Uses receiver publicKey to produce a
   * ciphertext and a sharedSecret. The receiver can recover that
   * secret by calling decaps() with its secret key and the ciphertext.
   *
   * Pass `folly::none` for cryptographically secure randomness, or a 32-byte
   * `seed` for deterministic tests. Rejects incorrect input sizes and invalid
   * ML-KEM public-key encodings.
   */
  virtual Status encaps(
      Ciphertext& ciphertext,
      SharedSecret& sharedSecret,
      Error& err,
      folly::ByteRange publicKey,
      folly::Optional<folly::ByteRange> seed) const = 0;

  /**
   * Uses the receiver secretKey and a ciphertext to
   * recover sharedSecret produced by encaps().
   *
   * Rejects incorrect input sizes. An invalid ciphertext
   * produces an unrelated fallback secret rather than an error (implicit
   * rejection).
   */
  virtual Status decaps(
      SharedSecret& sharedSecret,
      Error& err,
      folly::ByteRange secretKey,
      folly::ByteRange ciphertext) const = 0;
};

} // namespace fizz::crypto_primitives
