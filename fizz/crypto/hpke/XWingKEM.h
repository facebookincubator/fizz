/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <fizz/crypto/MLKEM768.h>
#include <fizz/crypto/Sha3.h>
#include <fizz/crypto/exchange/KeyExchange.h>
#include <fizz/crypto/hpke/KEM.h>
#include <folly/Optional.h>

#include <functional>
#include <memory>

namespace fizz::hpke {

/**
 * X-Wing, the hybrid ML-KEM-768 + X25519 KEM of
 * draft-connolly-cfrg-xwing-kem-11, as an HPKE KEM (KEMId::xwing,
 * draft-ietf-hpke-pq).
 *
 * https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html
 *
 * Receiver keys are derived from a 32-byte private-key seed.
 * Supports HPKE Base and Psk modes. Auth and AuthPsk are unsupported.
 * The supplied ML-KEM-768 and SHA-3 implementations must outlive this object.
 */
class XWingKEM : public KEM {
 public:
  static constexpr size_t kX25519Size = 32;
  static constexpr size_t kPrivateKeySize = 32;
  static constexpr size_t kPublicKeySize =
      crypto_primitives::MLKEM768::kPublicKeySize + kX25519Size;
  static constexpr size_t kEncSize =
      crypto_primitives::MLKEM768::kCiphertextSize + kX25519Size;
  static constexpr size_t kSharedSecretSize =
      crypto_primitives::Sha3::kSha3_256Size;
  // ML-KEM-768 seed `m` || X25519 ephemeral private key.
  static constexpr size_t kEncapsSeedSize =
      crypto_primitives::MLKEM768::kEncapsSeedSize + kX25519Size;

  /**
   * Returns an X25519 key exchange. Given privateKey, it must hold that key;
   * otherwise XWingKEM generates a fresh key pair on it.
   */
  using X25519Factory = std::function<Status(
      std::unique_ptr<KeyExchange>& ret,
      Error& err,
      folly::Optional<folly::ByteRange> privateKey)>;

  /**
   * An instance that can only encapsulate (an HPKE sender).
   */
  static Status createSender(
      std::unique_ptr<XWingKEM>& ret,
      Error& err,
      const crypto_primitives::MLKEM768& mlkem,
      const crypto_primitives::Sha3& sha3,
      X25519Factory x25519Factory);

  /**
   * An HPKE receiver with keys derived from privateKeySeed.
   */
  static Status createReceiver(
      std::unique_ptr<XWingKEM>& ret,
      Error& err,
      const crypto_primitives::MLKEM768& mlkem,
      const crypto_primitives::Sha3& sha3,
      X25519Factory x25519Factory,
      folly::ByteRange privateKeySeed);

  /**
   * Receiver only: the public key, pk_M (ML-KEM-768) || pk_X (X25519).
   */
  Status getPublicKey(std::unique_ptr<folly::IOBuf>& ret, Error& err) const;

  /**
   * Uses the receiver's public key pkR to produce an X-Wing ciphertext
   * and shared secret in ret.
   *
   * Fails on invalid input sizes, ML-KEM encapsulation key checks, or errors
   * from the supplied X25519 backend.
   */
  Status encap(EncapResult& ret, Error& err, folly::ByteRange pkR) override;

  /**
   * Like encap(), but uses 64-byte eseed for mlkem encapsulation randomness
   * and the ephemeral x25519 private key. Only for known-answer tests.
   */
  Status encapDerand(
      EncapResult& ret,
      Error& err,
      folly::ByteRange pkR,
      folly::ByteRange eseed);

  /**
   * Computes the X-Wing shared secret from enc using the receiver's keys.
   * Invalid ML-KEM ciphertexts use implicit rejection. X25519 errors are
   * propagated from the supplied backend.
   *
   * decap() doesn't modify the receiver, so one receiver can serve concurrent
   * decapsulations if its X25519 KeyExchange allows concurrent
   * generateSharedSecret() calls.
   */
  Status decap(
      std::unique_ptr<folly::IOBuf>& ret,
      Error& err,
      folly::ByteRange enc) override;

  Status getKEMId(hpke::KEMId& ret, Error& err) const override;

 private:
  struct ReceiverKey {
    crypto_primitives::MLKEM768::SecretKey mlkemSecretKey;
    crypto_primitives::MLKEM768::PublicKey mlkemPublicKey{};
    std::unique_ptr<KeyExchange> x25519;
    std::unique_ptr<folly::IOBuf> x25519PublicKey;
  };

  XWingKEM(
      const crypto_primitives::MLKEM768& mlkem,
      const crypto_primitives::Sha3& sha3,
      X25519Factory x25519Factory,
      std::unique_ptr<ReceiverKey> receiverKey)
      : mlkem_{mlkem},
        sha3_{sha3},
        x25519Factory_{std::move(x25519Factory)},
        receiverKey_{std::move(receiverKey)} {}

  Status encapImpl(
      EncapResult& ret,
      Error& err,
      folly::ByteRange pkR,
      folly::Optional<folly::ByteRange> eseed) const;

  const crypto_primitives::MLKEM768& mlkem_;
  const crypto_primitives::Sha3& sha3_;
  X25519Factory x25519Factory_;
  // Only set on receivers.
  std::unique_ptr<ReceiverKey> receiverKey_;
};

} // namespace fizz::hpke
