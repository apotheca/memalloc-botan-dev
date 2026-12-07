{-# LANGUAGE
    CApiFFI
#-}

module Botan.C.Prelude where

import Prelude
import Data.Word

foreign import capi safe "botan/ffi.h botan_ffi_api_version"
    botan_ffi_api_version :: IO Word32
