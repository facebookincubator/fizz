/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#include <fizz/backend/openssl/OpenSSL.h>
#include <fizz/crypto/hpke/DHKEM.h>
#include <fizz/crypto/hpke/KEM.h>
#include <folly/portability/GTest.h>

namespace fizz {
namespace hpke {
namespace test {

namespace {

// Implements only the mandatory (non-Auth) part of the KEM interface.
class BaseModeOnlyKEM : public KEM {
 public:
  Status encap(
      EncapResult& /* ret */,
      Error& /* err */,
      folly::ByteRange /* pkR */) override {
    return Status::Success;
  }

  Status decap(
      std::unique_ptr<folly::IOBuf>& /* ret */,
      Error& /* err */,
      folly::ByteRange /* enc */) override {
    return Status::Success;
  }

  Status getKEMId(KEMId& ret, Error& /* err */) const override {
    ret = KEMId::x25519;
    return Status::Success;
  }
};

std::unique_ptr<KEM> makeX25519DHKEM(std::unique_ptr<KeyExchange> kex) {
  return std::make_unique<DHKEM>(
      std::move(kex),
      NamedGroup::x25519,
      std::make_unique<Hkdf>(Hkdf::v1(openssl::hasherFactory<Sha256>())));
}

} // namespace

TEST(KEMTest, DHKEMWorksThroughKEMInterface) {
  Error err;
  auto receiverKex = std::make_unique<openssl::X25519KeyExchange>();
  ASSERT_EQ(receiverKex->generateKeyPair(err), Status::Success);
  std::unique_ptr<folly::IOBuf> pkR;
  ASSERT_EQ(receiverKex->getKeyShare(pkR, err), Status::Success);
  const auto sender =
      makeX25519DHKEM(std::make_unique<openssl::X25519KeyExchange>());
  const auto receiver = makeX25519DHKEM(std::move(receiverKex));

  KEM::EncapResult encapResult;
  ASSERT_EQ(sender->encap(encapResult, err, pkR->coalesce()), Status::Success);
  std::unique_ptr<folly::IOBuf> decapSecret;
  ASSERT_EQ(
      receiver->decap(decapSecret, err, encapResult.enc->coalesce()),
      Status::Success);
  KEMId kemId;
  ASSERT_EQ(receiver->getKEMId(kemId, err), Status::Success);

  EXPECT_TRUE(folly::IOBufEqualTo()(encapResult.sharedSecret, decapSecret));
  EXPECT_EQ(kemId, KEMId::x25519);
}

TEST(KEMTest, AuthModesFailUnlessImplemented) {
  BaseModeOnlyKEM kem;
  Error err;
  KEM::EncapResult encapResult;
  std::unique_ptr<folly::IOBuf> sharedSecret;

  EXPECT_EQ(kem.authEncap(encapResult, err, folly::ByteRange()), Status::Fail);
  EXPECT_EQ(
      kem.authDecap(sharedSecret, err, folly::ByteRange(), folly::ByteRange()),
      Status::Fail);
}

} // namespace test
} // namespace hpke
} // namespace fizz
