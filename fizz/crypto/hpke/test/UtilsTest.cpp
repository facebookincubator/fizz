/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#include <fizz/crypto/hpke/Utils.h>
#include <fizz/crypto/test/TestUtil.h>
#include <folly/portability/GTest.h>

namespace fizz {
namespace hpke {
namespace test {

TEST(HpkeUtilsTest, XWingEncSize) {
  size_t encSize = 0;
  Error err;

  ASSERT_EQ(nenc(encSize, err, KEMId::xwing), Status::Success);

  EXPECT_EQ(encSize, 1120);
}

TEST(HpkeUtilsTest, XWingSuiteId) {
  // suite_id of the X-Wing / HKDF-SHA256 / ChaCha20Poly1305 test vector in
  // draft-ietf-hpke-pq.
  const auto expectedSuiteId = fizz::test::toIOBuf("48504b45647a00010003");
  std::unique_ptr<folly::IOBuf> suiteId;
  Error err;

  ASSERT_EQ(
      generateHpkeSuiteId(
          suiteId,
          err,
          KEMId::xwing,
          KDFId::Sha256,
          AeadId::TLS_CHACHA20_POLY1305_SHA256),
      Status::Success);

  EXPECT_TRUE(folly::IOBufEqualTo()(suiteId, expectedSuiteId));
}

} // namespace test
} // namespace hpke
} // namespace fizz
