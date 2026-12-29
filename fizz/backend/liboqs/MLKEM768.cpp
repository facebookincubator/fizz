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
#include <oqs/kem.h>
#endif

namespace fizz::liboqs {

#if FIZZ_OQS_HAS_DERAND_AND_SHA3
namespace {

struct SecureAllocationDeleter {
  size_t size;

  void operator()(uint8_t* buffer) const noexcept {
    if (buffer != nullptr) {
      OQS_MEM_cleanse(buffer, size);
      delete[] buffer;
    }
  }
};

using SecureAllocation = std::unique_ptr<uint8_t[], SecureAllocationDeleter>;

static std::unique_ptr<folly::IOBuf> makeSecureBuffer(size_t size) {
  auto allocation =
      SecureAllocation{new uint8_t[size], SecureAllocationDeleter{size}};
  return folly::IOBuf::takeOwnership(std::move(allocation), size);
}

static Status checkSize(Error& err, folly::ByteRange input, size_t expected) {
  if (input.size() != expected) {
    return err.error("invalid input: wrong size");
  }
  return Status::Success;
}

class MLKEM768 final : public crypto_primitives::MLKEM768 {
 public:
  MLKEM768() : kem_{OQS_KEM_new(OQS_KEM_alg_ml_kem_768)} {}

  bool isInitialized() const {
    return kem_ != nullptr;
  }

  Status keyGenFromSeed(
      PublicKey& publicKey,
      SecretKey& secretKey,
      Error& err,
      folly::ByteRange seed) const override;

  Status encaps(
      Ciphertext& ciphertext,
      SharedSecret& sharedSecret,
      Error& err,
      folly::ByteRange publicKey,
      folly::Optional<folly::ByteRange> seed) const override;

  Status decaps(
      SharedSecret& sharedSecret,
      Error& err,
      folly::ByteRange secretKey,
      folly::ByteRange ciphertext) const override;

 private:
  struct KemDeleter {
    void operator()(OQS_KEM* kem) const {
      OQS_KEM_free(kem);
    }
  };

  std::unique_ptr<OQS_KEM, KemDeleter> kem_;
};

Status MLKEM768::keyGenFromSeed(
    PublicKey& publicKey,
    SecretKey& secretKey,
    Error& err,
    folly::ByteRange seed) const {
  FIZZ_RETURN_ON_ERROR(checkSize(err, seed, kKeyGenSeedSize));
  auto generatedSecretKey = makeSecureBuffer(kSecretKeySize);
  if (OQS_KEM_keypair_derand(
          kem_.get(),
          publicKey.data(),
          generatedSecretKey->writableData(),
          seed.data()) != OQS_SUCCESS) {
    return err.error("mlkem768 key generation failed");
  }
  secretKey = std::move(generatedSecretKey);
  return Status::Success;
}

Status MLKEM768::encaps(
    Ciphertext& ciphertext,
    SharedSecret& sharedSecret,
    Error& err,
    folly::ByteRange publicKey,
    folly::Optional<folly::ByteRange> seed) const {
  FIZZ_RETURN_ON_ERROR(checkSize(err, publicKey, kPublicKeySize));
  if (seed.has_value()) {
    FIZZ_RETURN_ON_ERROR(checkSize(err, *seed, kEncapsSeedSize));
  }
  auto generatedSharedSecret = makeSecureBuffer(kSharedSecretSize);
  const OQS_STATUS status = seed.has_value()
      ? OQS_KEM_encaps_derand(
            kem_.get(),
            ciphertext.data(),
            generatedSharedSecret->writableData(),
            publicKey.data(),
            seed->data())
      : OQS_KEM_encaps(
            kem_.get(),
            ciphertext.data(),
            generatedSharedSecret->writableData(),
            publicKey.data());
  if (status != OQS_SUCCESS) {
    return err.error("mlkem768 encapsulation failed");
  }
  sharedSecret = std::move(generatedSharedSecret);
  return Status::Success;
}

Status MLKEM768::decaps(
    SharedSecret& sharedSecret,
    Error& err,
    folly::ByteRange secretKey,
    folly::ByteRange ciphertext) const {
  FIZZ_RETURN_ON_ERROR(checkSize(err, secretKey, kSecretKeySize));
  FIZZ_RETURN_ON_ERROR(checkSize(err, ciphertext, kCiphertextSize));
  auto generatedSharedSecret = makeSecureBuffer(kSharedSecretSize);
  if (OQS_KEM_decaps(
          kem_.get(),
          generatedSharedSecret->writableData(),
          ciphertext.data(),
          secretKey.data()) != OQS_SUCCESS) {
    return err.error("mlkem768 decapsulation failed");
  }
  sharedSecret = std::move(generatedSharedSecret);
  return Status::Success;
}

} // namespace
#endif

const crypto_primitives::MLKEM768* mlkem768() {
#if FIZZ_OQS_HAS_DERAND_AND_SHA3
  static const MLKEM768 instance;
  return instance.isInitialized() ? &instance : nullptr;
#else
  return nullptr;
#endif
}

} // namespace fizz::liboqs
