/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#include <fizz/fizz-config.h>

#if FIZZ_OQS_HAS_DERAND_AND_SHA3

#include <fizz/backend/liboqs/Primitives.h>
#include <fizz/backend/liboqs/test/XWingTestUtil.h>
#include <fizz/backend/liboqs/test/XWingTestVectors.h>
#include <fizz/crypto/exchange/test/Mocks.h>
#include <folly/String.h>
#include <folly/portability/GTest.h>
#include <oqs/sha3.h>

#include <stdexcept>

namespace fizz::liboqs::test {

namespace {

std::unique_ptr<XWingKEM> makeSender() {
  std::unique_ptr<XWingKEM> kem;
  Error err;
  FIZZ_THROW_ON_ERROR(createXWingSender(kem, err, opensslX25519()), err);
  return kem;
}

std::unique_ptr<XWingKEM> makeReceiver(folly::ByteRange privateKey) {
  std::unique_ptr<XWingKEM> kem;
  Error err;
  FIZZ_THROW_ON_ERROR(
      createXWingReceiver(kem, err, opensslX25519(), privateKey), err);
  return kem;
}

folly::ByteRange range(const std::string& bytes) {
  return folly::ByteRange(folly::StringPiece(bytes));
}

std::string hex(const std::unique_ptr<folly::IOBuf>& buf) {
  return folly::hexlify(buf->coalesce());
}

const std::string kPrivateKey(XWingKEM::kPrivateKeySize, '\x42');

// X25519 inputs whose shared secret is all-zero for every private key: u = 0,
// u = 1, the two points of order 8, p - 1, p and p + 1, then the same with bit
// 255 set (which X25519 ignores). Cross-checked with an independent RFC 7748
// X25519 implementation.
constexpr std::array<folly::StringPiece, 14> kLowOrderX25519Points = {
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
};

// Replaces the trailing X25519 part (pk_X or ct_X) of a public key or enc.
std::string withX25519(std::string bytes, folly::StringPiece x25519Hex) {
  const auto x25519 = folly::unhexlify(x25519Hex);
  return bytes.replace(bytes.size() - x25519.size(), x25519.size(), x25519);
}

// The ML-KEM-768 shared secret of a test vector, from ML-KEM directly.
std::string mlkemSharedSecret(const XWingTestVector& vector) {
  const auto sk = folly::unhexlify(vector.sk);
  const auto ct = folly::unhexlify(vector.ct);
  const auto* mlkem = fizz::liboqs::mlkem768();
  if (!mlkem) {
    throw std::runtime_error("ML-KEM-768 is unavailable");
  }
  std::array<
      uint8_t,
      crypto_primitives::MLKEM768::kKeyGenSeedSize + XWingKEM::kX25519Size>
      expanded{};
  crypto_primitives::MLKEM768::PublicKey pkM{};
  crypto_primitives::MLKEM768::SecretKey skM;
  crypto_primitives::MLKEM768::SharedSecret ssM;
  Error err;
  const auto skRange = range(sk);
  OQS_SHA3_shake256(
      expanded.data(), expanded.size(), skRange.data(), skRange.size());
  FIZZ_THROW_ON_ERROR(
      mlkem->keyGenFromSeed(
          pkM,
          skM,
          err,
          folly::ByteRange(
              expanded.data(), crypto_primitives::MLKEM768::kKeyGenSeedSize)),
      err);
  FIZZ_THROW_ON_ERROR(
      mlkem->decaps(
          ssM,
          err,
          skM->coalesce(),
          range(ct).subpiece(0, crypto_primitives::MLKEM768::kCiphertextSize)),
      err);
  const auto bytes = ssM->coalesce();
  return std::string(bytes.begin(), bytes.end());
}

// The X-Wing combiner, SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\"),
// computed here independently of XWingKEM.
std::string combinerHex(
    const std::string& ssM,
    const std::string& ssX,
    const std::string& ctX,
    const std::string& pkX) {
  const auto input = ssM + ssX + ctX + pkX + "\\.//^\\";
  const auto inputRange = range(input);
  std::array<uint8_t, 32> digest{};
  OQS_SHA3_sha3_256(digest.data(), inputRange.data(), inputRange.size());
  return folly::hexlify(folly::ByteRange(digest));
}

} // namespace

// Known answers from draft-connolly-cfrg-xwing-kem-11, Appendix C.
class XWingKEMVectorTest : public ::testing::TestWithParam<XWingTestVector> {};

TEST_P(XWingKEMVectorTest, PublicKeyFromPrivateKey) {
  const auto& vector = GetParam();
  const auto receiver = makeReceiver(range(folly::unhexlify(vector.sk)));
  std::unique_ptr<folly::IOBuf> publicKey;
  Error err;

  ASSERT_EQ(receiver->getPublicKey(publicKey, err), Status::Success);

  EXPECT_EQ(hex(publicKey), vector.pk.str());
}

TEST_P(XWingKEMVectorTest, EncapDerand) {
  const auto& vector = GetParam();
  const auto sender = makeSender();
  const auto pk = folly::unhexlify(vector.pk);
  const auto eseed = folly::unhexlify(vector.eseed);
  hpke::KEM::EncapResult encapResult;
  Error err;

  ASSERT_EQ(
      sender->encapDerand(encapResult, err, range(pk), range(eseed)),
      Status::Success);

  EXPECT_EQ(hex(encapResult.enc), vector.ct.str());
  EXPECT_EQ(hex(encapResult.sharedSecret), vector.ss.str());
}

TEST_P(XWingKEMVectorTest, Decap) {
  const auto& vector = GetParam();
  const auto receiver = makeReceiver(range(folly::unhexlify(vector.sk)));
  const auto ct = folly::unhexlify(vector.ct);
  std::unique_ptr<folly::IOBuf> sharedSecret;
  Error err;

  ASSERT_EQ(receiver->decap(sharedSecret, err, range(ct)), Status::Success);

  EXPECT_EQ(hex(sharedSecret), vector.ss.str());
}

INSTANTIATE_TEST_SUITE_P(
    XWingDraftVectors,
    XWingKEMVectorTest,
    ::testing::ValuesIn(kXWingTestVectors));

TEST(XWingKEMTest, RandomEncapDecapsToSameSecret) {
  const auto receiver = makeReceiver(range(kPrivateKey));
  const auto sender = makeSender();
  std::unique_ptr<folly::IOBuf> pkR;
  Error err;
  ASSERT_EQ(receiver->getPublicKey(pkR, err), Status::Success);
  hpke::KEM::EncapResult first;
  hpke::KEM::EncapResult second;
  std::unique_ptr<folly::IOBuf> decapSecret;

  ASSERT_EQ(sender->encap(first, err, pkR->coalesce()), Status::Success);
  ASSERT_EQ(sender->encap(second, err, pkR->coalesce()), Status::Success);
  ASSERT_EQ(
      receiver->decap(decapSecret, err, first.enc->coalesce()),
      Status::Success);

  EXPECT_EQ(first.enc->computeChainDataLength(), XWingKEM::kEncSize);
  EXPECT_EQ(hex(first.sharedSecret), hex(decapSecret));
  EXPECT_NE(hex(first.enc), hex(second.enc));
  EXPECT_NE(hex(first.sharedSecret), hex(second.sharedSecret));
}

TEST(XWingKEMTest, SharedSecretClonesOutliveOriginalIOBufs) {
  const auto& vector = kXWingTestVectors[0];
  const auto sender = makeSender();
  const auto receiver = makeReceiver(range(folly::unhexlify(vector.sk)));
  const auto pk = folly::unhexlify(vector.pk);
  const auto eseed = folly::unhexlify(vector.eseed);
  const auto ct = folly::unhexlify(vector.ct);
  hpke::KEM::EncapResult encapResult;
  std::unique_ptr<folly::IOBuf> decapSecret;
  Error err;

  ASSERT_EQ(
      sender->encapDerand(encapResult, err, range(pk), range(eseed)),
      Status::Success);
  auto retainedEncapSecret = encapResult.sharedSecret->clone();
  encapResult.sharedSecret.reset();
  ASSERT_EQ(receiver->decap(decapSecret, err, range(ct)), Status::Success);
  auto retainedDecapSecret = decapSecret->clone();
  decapSecret.reset();

  EXPECT_EQ(hex(retainedEncapSecret), vector.ss.str());
  EXPECT_EQ(hex(retainedDecapSecret), vector.ss.str());
}

TEST(XWingKEMTest, TamperedEncYieldsDifferentSecret) {
  const auto& vector = kXWingTestVectors[0];
  const auto receiver = makeReceiver(range(folly::unhexlify(vector.sk)));
  auto ct = folly::unhexlify(vector.ct);
  ct[0] ^= 0x01;
  std::unique_ptr<folly::IOBuf> sharedSecret;
  Error err;

  // ML-KEM implicit rejection: an altered ciphertext decapsulates to an
  // unrelated secret instead of failing.
  ASSERT_EQ(receiver->decap(sharedSecret, err, range(ct)), Status::Success);

  EXPECT_NE(hex(sharedSecret), vector.ss.str());
}

// The supplied X25519 backend decides whether low-order inputs are accepted.
class XWingKEMLowOrderTest
    : public ::testing::TestWithParam<folly::StringPiece> {};

TEST_P(XWingKEMLowOrderTest, DecapPropagatesLowOrderRejection) {
  const auto& vector = kXWingTestVectors[0];
  const auto receiver = makeReceiver(range(folly::unhexlify(vector.sk)));
  const auto ct = withX25519(folly::unhexlify(vector.ct), GetParam());
  std::unique_ptr<folly::IOBuf> sharedSecret;
  Error err;

  EXPECT_EQ(receiver->decap(sharedSecret, err, range(ct)), Status::Fail);
}

TEST_P(XWingKEMLowOrderTest, EncapRejectsLowOrderPublicKey) {
  const auto& vector = kXWingTestVectors[0];
  const auto sender = makeSender();
  const auto pk = withX25519(folly::unhexlify(vector.pk), GetParam());
  const auto eseed = folly::unhexlify(vector.eseed);
  hpke::KEM::EncapResult encapResult;
  Error err;

  EXPECT_EQ(sender->encap(encapResult, err, range(pk)), Status::Fail);
  EXPECT_EQ(
      sender->encapDerand(encapResult, err, range(pk), range(eseed)),
      Status::Fail);
}

TEST_P(XWingKEMLowOrderTest, DecapAcceptsPermissiveX25519ZeroSecret) {
  const auto& vector = kXWingTestVectors[0];
  const auto pkX = folly::unhexlify(vector.pk).substr(
      crypto_primitives::MLKEM768::kPublicKeySize);
  XWingKEM::X25519Factory permissiveX25519 =
      [pkX](
          std::unique_ptr<KeyExchange>& ret,
          Error& /* err */,
          folly::Optional<folly::ByteRange> /* privateKey */) {
        auto kex = std::make_unique<::testing::StrictMock<MockKeyExchange>>();
        EXPECT_CALL(*kex, _getKeyShare()).WillOnce([pkX]() {
          return folly::IOBuf::copyBuffer(pkX);
        });
        EXPECT_CALL(*kex, _generateSharedSecret(::testing::_))
            .WillOnce([](folly::ByteRange) {
              return folly::IOBuf::copyBuffer(
                  std::string(XWingKEM::kX25519Size, '\0'));
            });
        ret = std::move(kex);
        return Status::Success;
      };
  std::unique_ptr<XWingKEM> receiver;
  std::unique_ptr<folly::IOBuf> sharedSecret;
  Error err;
  const auto ct = withX25519(folly::unhexlify(vector.ct), GetParam());
  ASSERT_EQ(
      createXWingReceiver(
          receiver, err, permissiveX25519, range(folly::unhexlify(vector.sk))),
      Status::Success);

  ASSERT_EQ(receiver->decap(sharedSecret, err, range(ct)), Status::Success);
  EXPECT_EQ(
      hex(sharedSecret),
      combinerHex(
          mlkemSharedSecret(vector),
          std::string(XWingKEM::kX25519Size, '\0'),
          folly::unhexlify(GetParam()),
          pkX));
}

INSTANTIATE_TEST_SUITE_P(
    LowOrderX25519Points,
    XWingKEMLowOrderTest,
    ::testing::ValuesIn(kLowOrderX25519Points));

TEST(XWingKEMTest, EncapAcceptsLowOrderPublicKeyWithPermissiveX25519) {
  const auto& vector = kXWingTestVectors[0];
  const auto pk =
      withX25519(folly::unhexlify(vector.pk), kLowOrderX25519Points[0]);
  const auto eseed = folly::unhexlify(vector.eseed);
  // An X25519 backend that returns the all-zero secret instead of failing.
  XWingKEM::X25519Factory permissiveX25519 =
      [](std::unique_ptr<KeyExchange>& ret,
         Error& /* err */,
         folly::Optional<folly::ByteRange> /* privateKey */) {
        auto kex = std::make_unique<::testing::NiceMock<MockKeyExchange>>();
        ON_CALL(*kex, _getKeyShare()).WillByDefault([]() {
          return folly::IOBuf::copyBuffer(
              std::string(XWingKEM::kX25519Size, '\x09'));
        });
        ON_CALL(*kex, _generateSharedSecret(::testing::_))
            .WillByDefault([](folly::ByteRange) {
              return folly::IOBuf::copyBuffer(
                  std::string(XWingKEM::kX25519Size, '\0'));
            });
        ret = std::move(kex);
        return Status::Success;
      };
  std::unique_ptr<XWingKEM> sender;
  hpke::KEM::EncapResult encapResult;
  Error err;
  ASSERT_EQ(createXWingSender(sender, err, permissiveX25519), Status::Success);

  ASSERT_EQ(
      sender->encapDerand(encapResult, err, range(pk), range(eseed)),
      Status::Success);
  EXPECT_EQ(
      hex(encapResult.sharedSecret),
      combinerHex(
          mlkemSharedSecret(vector),
          std::string(XWingKEM::kX25519Size, '\0'),
          std::string(XWingKEM::kX25519Size, '\x09'),
          std::string(XWingKEM::kX25519Size, '\0')));
}

TEST(XWingKEMTest, DecapPropagatesOtherX25519Failures) {
  const auto& vector = kXWingTestVectors[0];
  const auto pkX = folly::unhexlify(vector.pk).substr(
      crypto_primitives::MLKEM768::kPublicKeySize);
  // Fails every shared secret computation, so only inputs that reach the
  // backend fail.
  XWingKEM::X25519Factory failingX25519 =
      [pkX](
          std::unique_ptr<KeyExchange>& ret,
          Error& /* err */,
          folly::Optional<folly::ByteRange> /* privateKey */) {
        auto kex = std::make_unique<::testing::NiceMock<MockKeyExchange>>();
        EXPECT_CALL(*kex, _getKeyShare()).WillOnce([pkX]() {
          return folly::IOBuf::copyBuffer(pkX);
        });
        EXPECT_CALL(*kex, _generateSharedSecret(::testing::_))
            .WillRepeatedly(
                ::testing::Throw(std::runtime_error("X25519 backend failure")));
        ret = std::move(kex);
        return Status::Success;
      };
  std::unique_ptr<XWingKEM> receiver;
  std::unique_ptr<folly::IOBuf> sharedSecret;
  Error err;
  ASSERT_EQ(
      createXWingReceiver(
          receiver, err, failingX25519, range(folly::unhexlify(vector.sk))),
      Status::Success);
  const auto ct = folly::unhexlify(vector.ct);

  EXPECT_EQ(receiver->decap(sharedSecret, err, range(ct)), Status::Fail);
  EXPECT_STREQ(err.msg(), "X25519 backend failure");
  // Low-order inputs also reach the supplied backend.
  EXPECT_EQ(
      receiver->decap(
          sharedSecret, err, range(withX25519(ct, kLowOrderX25519Points[0]))),
      Status::Fail);
}

TEST(XWingKEMTest, EncapChecksInputsBeforeCreatingEphemeralKey) {
  const auto& vector = kXWingTestVectors[0];
  const auto pk = folly::unhexlify(vector.pk);
  const auto lowOrderPk = withX25519(pk, kLowOrderX25519Points[0]);
  const auto eseed = folly::unhexlify(vector.eseed);
  int ephemeralKeys = 0;
  XWingKEM::X25519Factory countingX25519 =
      [&ephemeralKeys, x25519 = opensslX25519()](
          std::unique_ptr<KeyExchange>& ret,
          Error& err,
          folly::Optional<folly::ByteRange> privateKey) {
        ++ephemeralKeys;
        return x25519(ret, err, privateKey);
      };
  std::unique_ptr<XWingKEM> sender;
  hpke::KEM::EncapResult encapResult;
  Error err;
  ASSERT_EQ(createXWingSender(sender, err, countingX25519), Status::Success);

  EXPECT_EQ(
      sender->encap(encapResult, err, range(pk).subpiece(1)), Status::Fail);
  EXPECT_EQ(
      sender->encapDerand(
          encapResult, err, range(pk), range(eseed).subpiece(1)),
      Status::Fail);
  EXPECT_EQ(ephemeralKeys, 0);
  EXPECT_EQ(sender->encap(encapResult, err, range(pk)), Status::Success);
  EXPECT_EQ(ephemeralKeys, 1);
  EXPECT_EQ(sender->encap(encapResult, err, range(lowOrderPk)), Status::Fail);
  EXPECT_EQ(ephemeralKeys, 2);
}

TEST(XWingKEMTest, FailsWhenX25519BackendReturnsNothing) {
  const auto& vector = kXWingTestVectors[0];
  const auto sk = folly::unhexlify(vector.sk);
  const auto pkX = folly::unhexlify(vector.pk).substr(
      crypto_primitives::MLKEM768::kPublicKeySize);
  // Reports success without producing a shared secret.
  XWingKEM::X25519Factory noSecretX25519 =
      [pkX](
          std::unique_ptr<KeyExchange>& ret,
          Error& /* err */,
          folly::Optional<folly::ByteRange> /* privateKey */) {
        auto kex = std::make_unique<::testing::NiceMock<MockKeyExchange>>();
        ON_CALL(*kex, _getKeyShare()).WillByDefault([pkX]() {
          return folly::IOBuf::copyBuffer(pkX);
        });
        ON_CALL(*kex, _generateSharedSecret(::testing::_))
            .WillByDefault([](folly::ByteRange) {
              return std::unique_ptr<folly::IOBuf>();
            });
        ret = std::move(kex);
        return Status::Success;
      };
  // Reports success without producing a public key.
  XWingKEM::X25519Factory noPublicKeyX25519 =
      [](std::unique_ptr<KeyExchange>& ret,
         Error& /* err */,
         folly::Optional<folly::ByteRange> /* privateKey */) {
        auto kex = std::make_unique<::testing::NiceMock<MockKeyExchange>>();
        ON_CALL(*kex, _getKeyShare()).WillByDefault([]() {
          return std::unique_ptr<folly::IOBuf>();
        });
        ret = std::move(kex);
        return Status::Success;
      };
  std::unique_ptr<XWingKEM> receiver;
  std::unique_ptr<XWingKEM> noPublicKeyReceiver;
  hpke::KEM::EncapResult encapResult;
  std::unique_ptr<folly::IOBuf> sharedSecret;
  Error err;
  ASSERT_EQ(
      createXWingReceiver(receiver, err, noSecretX25519, range(sk)),
      Status::Success);

  EXPECT_EQ(
      receiver->decap(sharedSecret, err, range(folly::unhexlify(vector.ct))),
      Status::Fail);
  EXPECT_EQ(
      receiver->encap(encapResult, err, range(folly::unhexlify(vector.pk))),
      Status::Fail);
  EXPECT_EQ(
      createXWingReceiver(
          noPublicKeyReceiver, err, noPublicKeyX25519, range(sk)),
      Status::Fail);
}

TEST(XWingKEMTest, KEMIdIsXWing) {
  hpke::KEMId kemId;
  Error err;

  ASSERT_EQ(makeSender()->getKEMId(kemId, err), Status::Success);

  EXPECT_EQ(kemId, hpke::KEMId::xwing);
}

TEST(XWingKEMTest, SenderHasNoPrivateKey) {
  const auto sender = makeSender();
  const std::string enc(XWingKEM::kEncSize, '\0');
  std::unique_ptr<folly::IOBuf> out;
  Error err;

  EXPECT_EQ(sender->getPublicKey(out, err), Status::Fail);
  EXPECT_EQ(sender->decap(out, err, range(enc)), Status::Fail);
}

TEST(XWingKEMTest, RejectsWrongInputSizes) {
  const auto& vector = kXWingTestVectors[0];
  const auto receiver = makeReceiver(range(folly::unhexlify(vector.sk)));
  const auto pk = folly::unhexlify(vector.pk);
  const auto eseed = folly::unhexlify(vector.eseed);
  const auto ct = folly::unhexlify(vector.ct);
  std::unique_ptr<XWingKEM> kem;
  hpke::KEM::EncapResult encapResult;
  std::unique_ptr<folly::IOBuf> sharedSecret;
  Error err;

  EXPECT_EQ(
      createXWingReceiver(
          kem, err, opensslX25519(), range(kPrivateKey).subpiece(1)),
      Status::Fail);
  EXPECT_EQ(
      receiver->encap(encapResult, err, range(pk).subpiece(1)), Status::Fail);
  EXPECT_EQ(
      receiver->encapDerand(
          encapResult, err, range(pk), range(eseed).subpiece(1)),
      Status::Fail);
  EXPECT_EQ(
      receiver->decap(sharedSecret, err, range(ct).subpiece(1)), Status::Fail);
}

TEST(XWingKEMTest, RejectsMissingX25519Factory) {
  const auto sk = folly::unhexlify(kXWingTestVectors[0].sk);
  std::unique_ptr<XWingKEM> kem;
  Error err;

  EXPECT_EQ(
      createXWingSender(kem, err, XWingKEM::X25519Factory()), Status::Fail);
  EXPECT_EQ(
      createXWingReceiver(kem, err, XWingKEM::X25519Factory(), range(sk)),
      Status::Fail);
}

} // namespace fizz::liboqs::test

#endif
