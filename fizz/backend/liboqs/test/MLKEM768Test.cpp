/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#include <fizz/backend/liboqs/Primitives.h>
#include <fizz/fizz-config.h>
#include <folly/portability/GTest.h>

#if FIZZ_OQS_HAS_DERAND_AND_SHA3

#include <fizz/backend/liboqs/test/XWingTestVectors.h>
#include <folly/String.h>
#include <oqs/sha3.h>

#include <algorithm>

namespace fizz::liboqs::test {

namespace {

template <typename Bytes>
folly::ByteRange range(const Bytes& bytes) {
  return folly::ByteRange(
      reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}

// X-Wing derives its ML-KEM-768 key pair from the first 64 bytes of
// SHAKE256(sk, 96)
// (draft-connolly-cfrg-xwing-kem-11, expandDecapsulationKey).
std::array<uint8_t, crypto_primitives::MLKEM768::kKeyGenSeedSize>
mlkemSeedFromXWingKey(folly::StringPiece skHex) {
  std::array<uint8_t, 96> expanded{};
  const auto sk = folly::unhexlify(skHex);
  const auto skRange = range(sk);
  OQS_SHA3_shake256(
      expanded.data(), expanded.size(), skRange.data(), skRange.size());
  std::array<uint8_t, crypto_primitives::MLKEM768::kKeyGenSeedSize> seed{};
  std::copy_n(expanded.begin(), seed.size(), seed.begin());
  return seed;
}

struct KeyPair {
  crypto_primitives::MLKEM768::PublicKey publicKey{};
  crypto_primitives::MLKEM768::SecretKey secretKey;
};

void keyGen(
    const crypto_primitives::MLKEM768& mlkem,
    KeyPair& keyPair,
    folly::ByteRange seed) {
  Error err;
  FIZZ_THROW_ON_ERROR(
      mlkem.keyGenFromSeed(keyPair.publicKey, keyPair.secretKey, err, seed),
      err);
}

} // namespace

// Each X-Wing vector embeds ML-KEM-768 values: pk_M is the first 1184 bytes
// of `pk`, ct_M the first 1088 bytes of `ct`, and the ML-KEM encapsulation
// seed `m` the first 32 bytes of `eseed`.
class MLKEM768XWingVectorTest
    : public ::testing::TestWithParam<XWingTestVector> {};

TEST_P(MLKEM768XWingVectorTest, KeyGenFromSeedMatchesVector) {
  const auto& vector = GetParam();
  const auto* mlkem = mlkem768();
  ASSERT_NE(mlkem, nullptr);
  KeyPair keyPair;

  keyGen(*mlkem, keyPair, range(mlkemSeedFromXWingKey(vector.sk)));

  EXPECT_EQ(
      folly::hexlify(keyPair.publicKey),
      vector.pk.subpiece(0, 2 * crypto_primitives::MLKEM768::kPublicKeySize)
          .str());
}

TEST_P(MLKEM768XWingVectorTest, EncapsFromSeedMatchesVectorAndDecaps) {
  const auto& vector = GetParam();
  const auto* mlkem = mlkem768();
  ASSERT_NE(mlkem, nullptr);
  KeyPair keyPair;
  keyGen(*mlkem, keyPair, range(mlkemSeedFromXWingKey(vector.sk)));
  const auto eseed = folly::unhexlify(vector.eseed);
  crypto_primitives::MLKEM768::Ciphertext ciphertext{};
  crypto_primitives::MLKEM768::SharedSecret encapsSecret;
  crypto_primitives::MLKEM768::SharedSecret decapsSecret;
  Error err;

  ASSERT_EQ(
      mlkem->encaps(
          ciphertext,
          encapsSecret,
          err,
          range(keyPair.publicKey),
          range(eseed).subpiece(
              0, crypto_primitives::MLKEM768::kEncapsSeedSize)),
      Status::Success);
  ASSERT_EQ(
      mlkem->decaps(
          decapsSecret, err, keyPair.secretKey->coalesce(), range(ciphertext)),
      Status::Success);

  EXPECT_EQ(
      folly::hexlify(ciphertext),
      vector.ct.subpiece(0, 2 * crypto_primitives::MLKEM768::kCiphertextSize)
          .str());
  EXPECT_EQ(
      folly::hexlify(encapsSecret->coalesce()),
      folly::hexlify(decapsSecret->coalesce()));
}

INSTANTIATE_TEST_SUITE_P(
    XWingDraftVectors,
    MLKEM768XWingVectorTest,
    ::testing::ValuesIn(kXWingTestVectors));

TEST(MLKEM768Test, RandomEncapsulationsDifferAndDecapsulate) {
  const auto* mlkem = mlkem768();
  ASSERT_NE(mlkem, nullptr);
  KeyPair keyPair;
  keyGen(*mlkem, keyPair, range(std::array<uint8_t, 64>{0x42}));
  crypto_primitives::MLKEM768::Ciphertext ciphertext1{};
  crypto_primitives::MLKEM768::Ciphertext ciphertext2{};
  crypto_primitives::MLKEM768::SharedSecret encapsSecret1;
  crypto_primitives::MLKEM768::SharedSecret encapsSecret2;
  crypto_primitives::MLKEM768::SharedSecret decapsSecret1;
  Error err;

  ASSERT_EQ(
      mlkem->encaps(
          ciphertext1,
          encapsSecret1,
          err,
          range(keyPair.publicKey),
          folly::none),
      Status::Success);
  ASSERT_EQ(
      mlkem->encaps(
          ciphertext2,
          encapsSecret2,
          err,
          range(keyPair.publicKey),
          folly::none),
      Status::Success);
  ASSERT_EQ(
      mlkem->decaps(
          decapsSecret1,
          err,
          keyPair.secretKey->coalesce(),
          range(ciphertext1)),
      Status::Success);

  EXPECT_NE(folly::hexlify(ciphertext1), folly::hexlify(ciphertext2));
  EXPECT_EQ(
      folly::hexlify(encapsSecret1->coalesce()),
      folly::hexlify(decapsSecret1->coalesce()));
}

TEST(MLKEM768Test, TamperedCiphertextYieldsDifferentSecret) {
  const auto* mlkem = mlkem768();
  ASSERT_NE(mlkem, nullptr);
  KeyPair keyPair;
  keyGen(*mlkem, keyPair, range(std::array<uint8_t, 64>{0x42}));
  crypto_primitives::MLKEM768::Ciphertext ciphertext{};
  crypto_primitives::MLKEM768::SharedSecret encapsSecret;
  crypto_primitives::MLKEM768::SharedSecret decapsSecret;
  Error err;
  ASSERT_EQ(
      mlkem->encaps(
          ciphertext, encapsSecret, err, range(keyPair.publicKey), folly::none),
      Status::Success);
  ciphertext[0] ^= 0x01;

  ASSERT_EQ(
      mlkem->decaps(
          decapsSecret, err, keyPair.secretKey->coalesce(), range(ciphertext)),
      Status::Success);

  EXPECT_NE(
      folly::hexlify(encapsSecret->coalesce()),
      folly::hexlify(decapsSecret->coalesce()));
}

TEST(MLKEM768Test, SecureBufferClonesOutliveOriginalIOBufs) {
  const auto* mlkem = mlkem768();
  ASSERT_NE(mlkem, nullptr);
  KeyPair keyPair;
  keyGen(*mlkem, keyPair, range(std::array<uint8_t, 64>{0x42}));
  auto retainedSecretKey = keyPair.secretKey->clone();
  keyPair.secretKey.reset();
  crypto_primitives::MLKEM768::Ciphertext ciphertext{};
  crypto_primitives::MLKEM768::SharedSecret encapsSecret;
  crypto_primitives::MLKEM768::SharedSecret decapsSecret;
  Error err;
  ASSERT_EQ(
      mlkem->encaps(
          ciphertext, encapsSecret, err, range(keyPair.publicKey), folly::none),
      Status::Success);
  auto retainedEncapsSecret = encapsSecret->clone();
  encapsSecret.reset();

  ASSERT_EQ(
      mlkem->decaps(
          decapsSecret, err, retainedSecretKey->coalesce(), range(ciphertext)),
      Status::Success);

  EXPECT_EQ(
      folly::hexlify(retainedEncapsSecret->coalesce()),
      folly::hexlify(decapsSecret->coalesce()));
}

TEST(MLKEM768Test, RejectsWrongInputSizes) {
  const auto* mlkem = mlkem768();
  ASSERT_NE(mlkem, nullptr);
  KeyPair keyPair;
  keyGen(*mlkem, keyPair, range(std::array<uint8_t, 64>{0x42}));
  const std::array<uint8_t, 63> shortKeyGenSeed{};
  const std::array<uint8_t, 31> shortEncapsSeed{};
  crypto_primitives::MLKEM768::Ciphertext ciphertext{};
  crypto_primitives::MLKEM768::SharedSecret sharedSecret;
  Error err;

  EXPECT_EQ(
      mlkem->keyGenFromSeed(
          keyPair.publicKey, keyPair.secretKey, err, range(shortKeyGenSeed)),
      Status::Fail);
  EXPECT_EQ(
      mlkem->encaps(
          ciphertext,
          sharedSecret,
          err,
          range(keyPair.publicKey).subpiece(1),
          folly::none),
      Status::Fail);
  EXPECT_EQ(
      mlkem->encaps(
          ciphertext,
          sharedSecret,
          err,
          range(keyPair.publicKey),
          range(shortEncapsSeed)),
      Status::Fail);
  EXPECT_EQ(
      mlkem->decaps(
          sharedSecret,
          err,
          keyPair.secretKey->coalesce().subpiece(1),
          range(ciphertext)),
      Status::Fail);
  EXPECT_EQ(
      mlkem->decaps(
          sharedSecret,
          err,
          keyPair.secretKey->coalesce(),
          range(ciphertext).subpiece(1)),
      Status::Fail);
}

} // namespace fizz::liboqs::test

#endif
