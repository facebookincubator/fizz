/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#include <fizz/crypto/hpke/XWingKEM.h>

#include <fizz/crypto/Utils.h>
#include <folly/ScopeGuard.h>

#include <array>
#include <cstring>

namespace fizz::hpke {

namespace {

using CombinedState =
    std::array<uint8_t, crypto_primitives::Sha3::kSha3_256Size>;

struct SecureAllocationDeleter {
  size_t size;

  void operator()(uint8_t* buffer) const noexcept {
    if (buffer != nullptr) {
      CryptoUtils::clean(folly::MutableByteRange(buffer, size));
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

// Combiner domain separation label, string "\.//^\"
constexpr std::array<uint8_t, 6> kXWingLabel =
    {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

// SHAKE256(sk, 96) = ML-KEM-768 key generation seed || X25519 private key.
constexpr size_t kExpandedKeySize =
    crypto_primitives::MLKEM768::kKeyGenSeedSize + XWingKEM::kX25519Size;

static Status checkSize(Error& err, folly::ByteRange input, size_t expected) {
  if (input.size() != expected) {
    return err.error("X-Wing: invalid input size");
  }
  return Status::Success;
}

static Status checkX25519Factory(
    Error& err,
    const XWingKEM::X25519Factory& factory) {
  if (!factory) {
    return err.error("X-Wing: missing X25519 factory");
  }
  return Status::Success;
}

static Status createX25519KeyExchange(
    std::unique_ptr<KeyExchange>& ret,
    Error& err,
    const XWingKEM::X25519Factory& factory,
    folly::Optional<folly::ByteRange> privateKey) {
  FIZZ_RETURN_ON_ERROR(factory(ret, err, privateKey));
  if (!ret) {
    return err.error(
        "X-Wing: X25519 factory returned null key exchange object");
  }
  return Status::Success;
}

static Status getX25519PublicKey(
    std::unique_ptr<folly::IOBuf>& ret,
    Error& err,
    const KeyExchange& kex) {
  std::unique_ptr<folly::IOBuf> share;
  FIZZ_RETURN_ON_ERROR(kex.getKeyShare(share, err));
  if (!share) {
    return err.error("X-Wing: null x25519 public key");
  }
  if (share->computeChainDataLength() != XWingKEM::kX25519Size) {
    return err.error("X-Wing: invalid input size");
  }
  ret = std::move(share);
  return Status::Success;
}

// Combines mlkem768 and x25519 shared secrets, senders ephemeral x25519 public
// key, receivers x25519 public key and xwing label. Hashes everything with
// SHA3-256 to produce the final shared secret of size kSharedSecretSize.
static Status combineInto(
    CombinedState& ret,
    Error& err,
    const crypto_primitives::Sha3& sha3,
    folly::ByteRange ssM,
    folly::ByteRange ssX,
    folly::ByteRange ctX,
    folly::ByteRange pkX) {
  FIZZ_RETURN_ON_ERROR(
      checkSize(err, ssM, crypto_primitives::MLKEM768::kSharedSecretSize));
  FIZZ_RETURN_ON_ERROR(checkSize(err, ssX, XWingKEM::kX25519Size));
  FIZZ_RETURN_ON_ERROR(checkSize(err, ctX, XWingKEM::kX25519Size));
  FIZZ_RETURN_ON_ERROR(checkSize(err, pkX, XWingKEM::kX25519Size));
  std::array<
      uint8_t,
      crypto_primitives::MLKEM768::kSharedSecretSize +
          3 * XWingKEM::kX25519Size + kXWingLabel.size()>
      input{};
  SCOPE_EXIT {
    CryptoUtils::clean(folly::range(input));
  };
  uint8_t* cursor = input.data();
  for (const folly::ByteRange part :
       {ssM, ssX, ctX, pkX, folly::ByteRange(kXWingLabel)}) {
    std::memcpy(cursor, part.data(), part.size());
    cursor += part.size();
  }
  return sha3.sha3_256(folly::range(ret), err, folly::range(input));
}

} // namespace

Status XWingKEM::createSender(
    std::unique_ptr<XWingKEM>& ret,
    Error& err,
    const crypto_primitives::MLKEM768& mlkem,
    const crypto_primitives::Sha3& sha3,
    X25519Factory x25519Factory) {
  FIZZ_RETURN_ON_ERROR(checkX25519Factory(err, x25519Factory));
  ret.reset(new XWingKEM(
      mlkem, sha3, std::move(x25519Factory), nullptr /*receiverKey=*/));
  return Status::Success;
}

// Caller assumes responsibility for setting private key (and corresponding
// public key) of underlying key exchange object generated from seed expansion.
Status XWingKEM::createReceiver(
    std::unique_ptr<XWingKEM>& ret,
    Error& err,
    const crypto_primitives::MLKEM768& mlkem,
    const crypto_primitives::Sha3& sha3,
    X25519Factory x25519Factory,
    folly::ByteRange privateKeySeed) {
  FIZZ_RETURN_ON_ERROR(checkX25519Factory(err, x25519Factory));
  FIZZ_RETURN_ON_ERROR(checkSize(err, privateKeySeed, kPrivateKeySize));

  std::array<uint8_t, kExpandedKeySize> expanded{};
  SCOPE_EXIT {
    CryptoUtils::clean(folly::range(expanded));
  };

  // Expand receiver private key seed to kExpandedKeySize size using SHAKE256
  // function. First MLKEM768::kKeyGenSeedSize bytes serve as mlkem seed for
  // generating receiver mlkem768 keypair, the rest (kExpandedKeySize -
  // MLKEM768::kKeyGenSeedSize) bytes serve as receivers x25519 private key.
  // Cache these values in ReceiverKey.
  FIZZ_RETURN_ON_ERROR(
      sha3.shake256(folly::range(expanded), err, privateKeySeed));
  const folly::ByteRange expandedRange(expanded);
  auto key = std::make_unique<ReceiverKey>();
  FIZZ_RETURN_ON_ERROR(mlkem.keyGenFromSeed(
      key->mlkemPublicKey,
      key->mlkemSecretKey,
      err,
      expandedRange.subpiece(0, crypto_primitives::MLKEM768::kKeyGenSeedSize)));
  if (!key->mlkemSecretKey ||
      key->mlkemSecretKey->computeChainDataLength() !=
          crypto_primitives::MLKEM768::kSecretKeySize) {
    return err.error("X-Wing: invalid ML-KEM secret key");
  }
  key->mlkemSecretKey->coalesce();
  FIZZ_RETURN_ON_ERROR(createX25519KeyExchange(
      key->x25519,
      err,
      x25519Factory,
      expandedRange.subpiece(crypto_primitives::MLKEM768::kKeyGenSeedSize)));

  // The caller-supplied factory must load the X25519 private key from the
  // expanded seed and make the corresponding public key available.
  // Retrieve that public key from the initialized backend.
  FIZZ_RETURN_ON_ERROR(
      getX25519PublicKey(key->x25519PublicKey, err, *key->x25519));
  key->x25519PublicKey->coalesce();

  ret.reset(
      new XWingKEM(mlkem, sha3, std::move(x25519Factory), std::move(key)));
  return Status::Success;
}

Status XWingKEM::getPublicKey(std::unique_ptr<folly::IOBuf>& ret, Error& err)
    const {
  if (!receiverKey_) {
    return err.error("X-Wing: null receiver key");
  }
  auto publicKey = folly::IOBuf::create(kPublicKeySize);
  std::memcpy(
      publicKey->writableTail(),
      receiverKey_->mlkemPublicKey.data(),
      receiverKey_->mlkemPublicKey.size());
  publicKey->append(receiverKey_->mlkemPublicKey.size());
  std::memcpy(
      publicKey->writableTail(),
      receiverKey_->x25519PublicKey->data(),
      receiverKey_->x25519PublicKey->length());
  publicKey->append(receiverKey_->x25519PublicKey->length());
  ret = std::move(publicKey);
  return Status::Success;
}

Status XWingKEM::encap(EncapResult& ret, Error& err, folly::ByteRange pkR) {
  return encapImpl(ret, err, pkR, folly::none);
}

Status XWingKEM::encapDerand(
    EncapResult& ret,
    Error& err,
    folly::ByteRange pkR,
    folly::ByteRange eseed) {
  return encapImpl(ret, err, pkR, eseed);
}

// encap() using receivers public key and an optional encapsulation seed.
// Populate output params {enc + shared secret}.
Status XWingKEM::encapImpl(
    EncapResult& ret,
    Error& err,
    folly::ByteRange pkR,
    folly::Optional<folly::ByteRange> eseed) const {
  FIZZ_RETURN_ON_ERROR(checkSize(err, pkR, kPublicKeySize));
  const auto pkM = pkR.subpiece(0, crypto_primitives::MLKEM768::kPublicKeySize);
  const auto pkX = pkR.subpiece(crypto_primitives::MLKEM768::kPublicKeySize);

  // eseed = ML-KEM-768 seed `m` || X25519 ephemeral private key.
  folly::Optional<folly::ByteRange> mlkemSeed;
  folly::Optional<folly::ByteRange> ephemeralKey;
  if (eseed.has_value()) {
    FIZZ_RETURN_ON_ERROR(checkSize(err, *eseed, kEncapsSeedSize));
    mlkemSeed =
        eseed->subpiece(0, crypto_primitives::MLKEM768::kEncapsSeedSize);
    ephemeralKey =
        eseed->subpiece(crypto_primitives::MLKEM768::kEncapsSeedSize);
  }

  std::unique_ptr<KeyExchange> ephemeral;
  FIZZ_RETURN_ON_ERROR(
      createX25519KeyExchange(ephemeral, err, x25519Factory_, ephemeralKey));
  if (!ephemeralKey.has_value()) {
    FIZZ_RETURN_ON_ERROR(ephemeral->generateKeyPair(err));
  }

  crypto_primitives::MLKEM768::Ciphertext ctM{};
  crypto_primitives::MLKEM768::SharedSecret ssM;
  FIZZ_RETURN_ON_ERROR(mlkem_.encaps(ctM, ssM, err, pkM, mlkemSeed));

  std::unique_ptr<folly::IOBuf> ctX;
  FIZZ_RETURN_ON_ERROR(getX25519PublicKey(ctX, err, *ephemeral));

  // Wipe out x25519 shared secret contents on scope exit.
  std::unique_ptr<folly::IOBuf> ssX;
  SCOPE_EXIT {
    if (ssX && !ssX->isShared()) {
      CryptoUtils::clean(
          folly::MutableByteRange(ssX->writableData(), ssX->length()));
    }
  };
  FIZZ_RETURN_ON_ERROR(ephemeral->generateSharedSecret(ssX, err, pkX));
  if (!ssX) {
    return err.error("X-Wing: null x25519 shared secret");
  }

  CombinedState combined{};
  SCOPE_EXIT {
    CryptoUtils::clean(folly::range(combined));
  };
  if (!ssM) {
    return err.error("X-Wing: null ML-KEM shared secret");
  }
  FIZZ_RETURN_ON_ERROR(combineInto(
      combined,
      err,
      sha3_,
      ssM->coalesce(),
      ssX->coalesce(),
      ctX->coalesce(),
      pkX));
  auto enc = folly::IOBuf::create(kEncSize);
  std::memcpy(enc->writableTail(), ctM.data(), ctM.size());
  enc->append(ctM.size());
  std::memcpy(enc->writableTail(), ctX->data(), ctX->length());
  enc->append(ctX->length());

  auto sharedSecret = makeSecureBuffer(kSharedSecretSize);
  std::memcpy(sharedSecret->writableData(), combined.data(), combined.size());
  ret = EncapResult{std::move(sharedSecret), std::move(enc)};
  return Status::Success;
}

// Compute mlkem + x25519 shared secrets from enc using
// the receiver's private keys, then combine them to get X-Wing shared secret.
// X25519 input validation follows the supplied backend's policy.
Status XWingKEM::decap(
    std::unique_ptr<folly::IOBuf>& ret,
    Error& err,
    folly::ByteRange enc) {
  if (!receiverKey_) {
    return err.error("X-Wing: no receiver keys loaded");
  }
  FIZZ_RETURN_ON_ERROR(checkSize(err, enc, kEncSize));
  const auto ctM =
      enc.subpiece(0, crypto_primitives::MLKEM768::kCiphertextSize);
  const auto ctX = enc.subpiece(crypto_primitives::MLKEM768::kCiphertextSize);

  crypto_primitives::MLKEM768::SharedSecret ssM;
  FIZZ_RETURN_ON_ERROR(mlkem_.decaps(
      ssM,
      err,
      folly::ByteRange(
          receiverKey_->mlkemSecretKey->data(),
          receiverKey_->mlkemSecretKey->length()),
      ctM));

  // Wipe x25519 shared secret on scope exit.
  std::unique_ptr<folly::IOBuf> ssX;
  SCOPE_EXIT {
    if (ssX && !ssX->isShared()) {
      CryptoUtils::clean(
          folly::MutableByteRange(ssX->writableData(), ssX->length()));
    }
  };
  FIZZ_RETURN_ON_ERROR(
      receiverKey_->x25519->generateSharedSecret(ssX, err, ctX));
  if (!ssX) {
    return err.error("X-Wing: null x25519 shared secret");
  }

  CombinedState combined{};
  SCOPE_EXIT {
    CryptoUtils::clean(folly::range(combined));
  };
  if (!ssM) {
    return err.error("X-Wing: null ML-KEM shared secret");
  }
  FIZZ_RETURN_ON_ERROR(combineInto(
      combined,
      err,
      sha3_,
      ssM->coalesce(),
      ssX->coalesce(),
      ctX,
      folly::ByteRange(
          receiverKey_->x25519PublicKey->data(),
          receiverKey_->x25519PublicKey->length())));
  auto sharedSecret = makeSecureBuffer(kSharedSecretSize);
  std::memcpy(sharedSecret->writableData(), combined.data(), combined.size());
  ret = std::move(sharedSecret);
  return Status::Success;
}

Status XWingKEM::getKEMId(hpke::KEMId& ret, Error& /* err */) const {
  ret = hpke::KEMId::xwing;
  return Status::Success;
}

} // namespace fizz::hpke
