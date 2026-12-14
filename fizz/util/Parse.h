/*
 *  Copyright (c) 2018-present, Facebook, Inc.
 *  All rights reserved.
 *
 *  This source code is licensed under the BSD-style license found in the
 *  LICENSE file in the root directory of this source tree.
 */

#pragma once
#include <fizz/util/Status.h>
#include <folly/Range.h>
#include <vector>

namespace fizz {

template <class T>
Status parse(T& ret, Error& err, folly::StringPiece s);

template <class T>
Status parseList(std::vector<T>& ret, Error& err, folly::StringPiece csv);

} // namespace fizz

#include <fizz/util/Parse-inl.h>
