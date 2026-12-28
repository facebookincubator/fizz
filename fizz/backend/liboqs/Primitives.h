/*
 *  Copyright (c) Meta Platforms, Inc. and affiliates.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <fizz/crypto/Sha3.h>

namespace fizz::liboqs {

/**
 * Returns the backend-owned SHA-3 instance, or nullptr when unavailable.
 */
const crypto_primitives::Sha3* sha3();

} // namespace fizz::liboqs
