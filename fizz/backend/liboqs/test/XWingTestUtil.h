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

#include <fizz/backend/liboqs/Primitives.h>
#include <fizz/backend/openssl/OpenSSL.h>
#include <fizz/crypto/hpke/XWingKEM.h>

namespace fizz::liboqs::test {

using hpke::XWingKEM;

/**
 * X25519 factory for XWingKEM backed by fizz's OpenSSL X25519KeyExchange.
 */
inline XWingKEM::X25519Factory opensslX25519() {
  return [](std::unique_ptr<KeyExchange>& ret,
            Error& err,
            folly::Optional<folly::ByteRange> privateKey) {
    auto kex = std::make_unique<openssl::X25519KeyExchange>();
    if (privateKey.has_value()) {
      FIZZ_RETURN_ON_ERROR(
          kex->setPrivateKey(err, folly::IOBuf::copyBuffer(*privateKey)));
    }
    ret = std::move(kex);
    return Status::Success;
  };
}

inline Status createXWingSender(
    std::unique_ptr<XWingKEM>& ret,
    Error& err,
    XWingKEM::X25519Factory x25519Factory) {
  const auto* mlkem = fizz::liboqs::mlkem768();
  if (!mlkem) {
    return err.error("ML-KEM-768 is unavailable");
  }
  const auto* sha3 = fizz::liboqs::sha3();
  if (!sha3) {
    return err.error("SHA-3 is unavailable");
  }
  return XWingKEM::createSender(
      ret, err, *mlkem, *sha3, std::move(x25519Factory));
}

inline Status createXWingReceiver(
    std::unique_ptr<XWingKEM>& ret,
    Error& err,
    XWingKEM::X25519Factory x25519Factory,
    folly::ByteRange privateKeySeed) {
  const auto* mlkem = fizz::liboqs::mlkem768();
  if (!mlkem) {
    return err.error("ML-KEM-768 is unavailable");
  }
  const auto* sha3 = fizz::liboqs::sha3();
  if (!sha3) {
    return err.error("SHA-3 is unavailable");
  }
  return XWingKEM::createReceiver(
      ret, err, *mlkem, *sha3, std::move(x25519Factory), privateKeySeed);
}

} // namespace fizz::liboqs::test

#endif
