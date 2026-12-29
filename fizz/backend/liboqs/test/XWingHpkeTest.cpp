/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#include <fizz/fizz-config.h>

#if FIZZ_OQS_HAS_DERAND_AND_SHA3

#include <fizz/backend/liboqs/test/XWingHpkeTestVector.h>
#include <fizz/backend/liboqs/test/XWingTestUtil.h>
#include <fizz/crypto/hpke/Hpke.h>
#include <fizz/crypto/hpke/Utils.h>
#include <fizz/crypto/test/TestUtil.h>
#include <folly/String.h>
#include <folly/portability/GTest.h>

#include <algorithm>

namespace fizz::liboqs::test {

namespace {

using fizz::test::toIOBuf;

// Encapsulates with fixed randomness so HPKE setup reproduces the vector.
class DerandXWingKEM : public hpke::KEM {
 public:
  DerandXWingKEM(std::unique_ptr<XWingKEM> kem, std::string eseed)
      : kem_{std::move(kem)}, eseed_{std::move(eseed)} {}

  Status encap(EncapResult& ret, Error& err, folly::ByteRange pkR) override {
    return kem_->encapDerand(
        ret, err, pkR, folly::ByteRange(folly::StringPiece(eseed_)));
  }

  Status decap(
      std::unique_ptr<folly::IOBuf>& ret,
      Error& err,
      folly::ByteRange enc) override {
    return kem_->decap(ret, err, enc);
  }

  Status getKEMId(hpke::KEMId& ret, Error& err) const override {
    return kem_->getKEMId(ret, err);
  }

 private:
  std::unique_ptr<XWingKEM> kem_;
  std::string eseed_;
};

std::unique_ptr<XWingKEM> makeSender() {
  std::unique_ptr<XWingKEM> kem;
  Error err;
  FIZZ_THROW_ON_ERROR(createXWingSender(kem, err, opensslX25519()), err);
  return kem;
}

std::unique_ptr<XWingKEM> makeReceiver(folly::StringPiece privateKeyHex) {
  const auto privateKey = folly::unhexlify(privateKeyHex);
  std::unique_ptr<XWingKEM> kem;
  Error err;
  FIZZ_THROW_ON_ERROR(
      createXWingReceiver(
          kem,
          err,
          opensslX25519(),
          folly::ByteRange(folly::StringPiece(privateKey))),
      err);
  return kem;
}

hpke::SetupParam makeSetupParam(
    std::unique_ptr<hpke::KEM> kem,
    CipherSuite suite) {
  std::unique_ptr<folly::IOBuf> suiteId;
  hpke::AeadId aeadId;
  Error err;
  FIZZ_THROW_ON_ERROR(hpke::getAeadId(aeadId, err, suite), err);
  FIZZ_THROW_ON_ERROR(
      hpke::generateHpkeSuiteId(
          suiteId, err, hpke::KEMId::xwing, hpke::KDFId::Sha256, aeadId),
      err);
  return hpke::SetupParam{
      std::move(kem),
      fizz::test::getCipher(suite),
      std::make_unique<hpke::Hkdf>(
          hpke::Hkdf::v1(openssl::hasherFactory<Sha256>())),
      std::move(suiteId)};
}

std::string hex(const std::unique_ptr<folly::IOBuf>& buf) {
  return folly::hexlify(buf->coalesce());
}

std::string exportSecret(
    const hpke::HpkeContext& context,
    const XWingHpkeExport& expected) {
  std::unique_ptr<folly::IOBuf> secret;
  Error err;
  FIZZ_THROW_ON_ERROR(
      context.exportSecret(
          secret, err, toIOBuf(expected.exporterContext), expected.length),
      err);
  return hex(secret);
}

} // namespace

// draft-ietf-hpke-pq known answers: X-Wing, HKDF-SHA256, ChaCha20Poly1305.
TEST(XWingHpkeTest, DraftVectorKEMValues) {
  const auto receiver = makeReceiver(kXWingHpkeSkR);
  const auto pkR = folly::unhexlify(kXWingHpkePkR);
  const auto ikmE = folly::unhexlify(kXWingHpkeIkmE);
  std::unique_ptr<folly::IOBuf> publicKey;
  hpke::KEM::EncapResult encapResult;
  Error err;

  ASSERT_EQ(receiver->getPublicKey(publicKey, err), Status::Success);
  ASSERT_EQ(
      makeSender()->encapDerand(
          encapResult,
          err,
          folly::ByteRange(folly::StringPiece(pkR)),
          folly::ByteRange(folly::StringPiece(ikmE))),
      Status::Success);

  EXPECT_EQ(hex(publicKey), kXWingHpkePkR.str());
  EXPECT_EQ(hex(encapResult.enc), kXWingHpkeEnc.str());
  EXPECT_EQ(hex(encapResult.sharedSecret), kXWingHpkeSharedSecret.str());
}

TEST(XWingHpkeTest, DraftVectorSealOpenAndExport) {
  const auto pkR = toIOBuf(kXWingHpkePkR);
  hpke::SetupResult sender;
  std::unique_ptr<hpke::HpkeContext> receiver;
  Error err;

  ASSERT_EQ(
      hpke::setupWithEncap(
          sender,
          err,
          hpke::Mode::Base,
          pkR->coalesce(),
          toIOBuf(kXWingHpkeInfo),
          folly::none,
          makeSetupParam(
              std::make_unique<DerandXWingKEM>(
                  makeSender(), folly::unhexlify(kXWingHpkeIkmE)),
              CipherSuite::TLS_CHACHA20_POLY1305_SHA256)),
      Status::Success);
  ASSERT_EQ(
      hpke::setupWithDecap(
          receiver,
          err,
          hpke::Mode::Base,
          sender.enc->coalesce(),
          folly::none,
          toIOBuf(kXWingHpkeInfo),
          folly::none,
          makeSetupParam(
              makeReceiver(kXWingHpkeSkR),
              CipherSuite::TLS_CHACHA20_POLY1305_SHA256)),
      Status::Success);

  EXPECT_EQ(hex(sender.enc), kXWingHpkeEnc.str());
  EXPECT_EQ(
      hex(sender.context->getExporterSecret()), kXWingHpkeExporterSecret.str());
  EXPECT_EQ(hex(receiver->getExporterSecret()), kXWingHpkeExporterSecret.str());
  // Each seal/open advances the sequence number, matching the vector's order.
  for (const auto& encryption : kXWingHpkeEncryptions) {
    const auto aad = toIOBuf(encryption.aad);
    std::unique_ptr<folly::IOBuf> ciphertext;
    std::unique_ptr<folly::IOBuf> plaintext;
    ASSERT_EQ(
        sender.context->seal(
            ciphertext, err, aad.get(), toIOBuf(encryption.pt)),
        Status::Success);
    ASSERT_EQ(
        receiver->open(plaintext, err, aad.get(), toIOBuf(encryption.ct)),
        Status::Success);
    EXPECT_EQ(hex(ciphertext), encryption.ct.str());
    EXPECT_EQ(hex(plaintext), encryption.pt.str());
  }
  for (const auto& expectedExport : kXWingHpkeExports) {
    EXPECT_EQ(
        exportSecret(*sender.context, expectedExport),
        expectedExport.exportedValue.str());
    EXPECT_EQ(
        exportSecret(*receiver, expectedExport),
        expectedExport.exportedValue.str());
  }
}

// The suite OHAI uses: X-Wing, HKDF-SHA256, AES-128-GCM.
TEST(XWingHpkeTest, RoundTripWithAes128Gcm) {
  auto receiverKem = makeReceiver(kXWingHpkeSkR);
  std::unique_ptr<folly::IOBuf> pkR;
  Error err;
  ASSERT_EQ(receiverKem->getPublicKey(pkR, err), Status::Success);
  const auto info = folly::IOBuf::copyBuffer("message/bhttp request");
  const auto request = folly::IOBuf::copyBuffer("GET /preview HTTP/1.1");
  hpke::SetupResult sender;
  std::unique_ptr<hpke::HpkeContext> receiver;
  std::unique_ptr<folly::IOBuf> ciphertext;
  std::unique_ptr<folly::IOBuf> plaintext;

  ASSERT_EQ(
      hpke::setupWithEncap(
          sender,
          err,
          hpke::Mode::Base,
          pkR->coalesce(),
          info->clone(),
          folly::none,
          makeSetupParam(makeSender(), CipherSuite::TLS_AES_128_GCM_SHA256)),
      Status::Success);
  ASSERT_EQ(
      hpke::setupWithDecap(
          receiver,
          err,
          hpke::Mode::Base,
          sender.enc->coalesce(),
          folly::none,
          info->clone(),
          folly::none,
          makeSetupParam(
              std::move(receiverKem), CipherSuite::TLS_AES_128_GCM_SHA256)),
      Status::Success);
  ASSERT_EQ(
      sender.context->seal(ciphertext, err, nullptr, request->clone()),
      Status::Success);
  ASSERT_EQ(
      receiver->open(plaintext, err, nullptr, std::move(ciphertext)),
      Status::Success);

  EXPECT_EQ(sender.enc->computeChainDataLength(), XWingKEM::kEncSize);
  EXPECT_TRUE(folly::IOBufEqualTo()(plaintext, request));
  EXPECT_EQ(
      hex(sender.context->getExporterSecret()),
      hex(receiver->getExporterSecret()));
}

// Fizz's OpenSSL X25519 backend rejects the low-order ct_X during setup.
TEST(XWingHpkeTest, LowOrderEncIsRejectedDuringSetup) {
  auto receiverKem = makeReceiver(kXWingHpkeSkR);
  std::unique_ptr<folly::IOBuf> pkR;
  Error err;
  ASSERT_EQ(receiverKem->getPublicKey(pkR, err), Status::Success);
  const auto info = folly::IOBuf::copyBuffer("message/bhttp request");
  const auto request = folly::IOBuf::copyBuffer("GET /preview HTTP/1.1");
  hpke::SetupResult sender;
  ASSERT_EQ(
      hpke::setupWithEncap(
          sender,
          err,
          hpke::Mode::Base,
          pkR->coalesce(),
          info->clone(),
          folly::none,
          makeSetupParam(makeSender(), CipherSuite::TLS_AES_128_GCM_SHA256)),
      Status::Success);
  const auto enc = sender.enc->to<std::string>();
  auto lowOrderEnc = enc;
  std::fill(lowOrderEnc.end() - XWingKEM::kX25519Size, lowOrderEnc.end(), '\0');
  std::unique_ptr<folly::IOBuf> ciphertext;
  ASSERT_EQ(
      sender.context->seal(ciphertext, err, nullptr, request->clone()),
      Status::Success);
  const auto setupReceiver = [&](std::unique_ptr<hpke::HpkeContext>& receiver,
                                 std::unique_ptr<XWingKEM> kem,
                                 const std::string& receivedEnc) {
    return hpke::setupWithDecap(
        receiver,
        err,
        hpke::Mode::Base,
        folly::ByteRange(folly::StringPiece(receivedEnc)),
        folly::none,
        info->clone(),
        folly::none,
        makeSetupParam(std::move(kem), CipherSuite::TLS_AES_128_GCM_SHA256));
  };
  std::unique_ptr<hpke::HpkeContext> receiver;
  std::unique_ptr<hpke::HpkeContext> lowOrderReceiver;
  std::unique_ptr<folly::IOBuf> plaintext;

  ASSERT_EQ(
      setupReceiver(receiver, std::move(receiverKem), enc), Status::Success);
  ASSERT_EQ(
      setupReceiver(lowOrderReceiver, makeReceiver(kXWingHpkeSkR), lowOrderEnc),
      Status::Fail);

  EXPECT_EQ(
      receiver->open(plaintext, err, nullptr, ciphertext->clone()),
      Status::Success);
  EXPECT_TRUE(folly::IOBufEqualTo()(plaintext, request));
}

TEST(XWingHpkeTest, AuthModeIsRejected) {
  const auto pkR = toIOBuf(kXWingHpkePkR);
  hpke::SetupResult sender;
  Error err;

  EXPECT_EQ(
      hpke::setupWithEncap(
          sender,
          err,
          hpke::Mode::Auth,
          pkR->coalesce(),
          toIOBuf(kXWingHpkeInfo),
          folly::none,
          makeSetupParam(makeSender(), CipherSuite::TLS_AES_128_GCM_SHA256)),
      Status::Fail);
}

} // namespace fizz::liboqs::test

#endif
