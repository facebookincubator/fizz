# Copyright (c) Meta Platforms, Inc. and affiliates.
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

include(CMakePushCheckState)
include(CheckCXXSourceCompiles)

function(check_liboqs_derand_and_sha3 result)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_LIBRARIES OQS::oqs)
  set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
  check_cxx_source_compiles([[
    #include <oqs/kem.h>
    #include <oqs/sha3.h>
    int main() {
      auto volatile keypair = &OQS_KEM_keypair_derand;
      auto volatile encaps = &OQS_KEM_encaps_derand;
      auto volatile sha3 = &OQS_SHA3_sha3_256;
      auto volatile shake = &OQS_SHA3_shake256;
      auto volatile cleanse = &OQS_MEM_cleanse;
      return keypair && encaps && sha3 && shake && cleanse ? 0 : 1;
    }
  ]] ${result})
  cmake_pop_check_state()
endfunction()
