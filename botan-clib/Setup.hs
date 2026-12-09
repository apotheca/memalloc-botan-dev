module Main where

import Distribution.PackageDescription
import Distribution.Simple hiding (Module, Version, Compiler)
import Distribution.Simple.LocalBuildInfo
import Distribution.Simple.Setup
import Distribution.Simple.Utils hiding (Suffix)
import Distribution.System
import Distribution.Utils.Path
import Distribution.Verbosity

import Control.Monad

import Data.Maybe
import Data.Monoid
import Data.List

import System.Exit
import System.Directory
import System.Environment
-- import System.FilePath
import System.Process

-- For tar / lzma (files are .tar.xz)
import qualified Data.ByteString.Lazy (ByteString)
import qualified Data.ByteString.Lazy as ByteString
import qualified Codec.Archive.Tar as Tar
import qualified Codec.Archive.Tar.Entry as Tar
import qualified Codec.Compression.Lzma as Lzma
import qualified System.FilePath.Posix as Posix
import Data.Bifunctor -- Because tar entries are bifunctors for reasons

-- Source: https://botan.randombit.net/handbook/building.html#configure-script-options

main :: IO ()
main = defaultMainWithHooks simpleUserHooks
    { confHook = botanConfHook
    }

botanVersion :: PackageDescription -> [Int]
botanVersion pkgd = take 3 $ versionNumbers (pkgVersion (package pkgd))

botanMajorVersion :: PackageDescription -> String
botanMajorVersion pkgd = show $ head (botanVersion pkgd)

botanVersionString :: PackageDescription -> String
botanVersionString pkgd = intercalate "." (fmap show $ botanVersion pkgd)

-- Eg botan-3
botanLibName :: PackageDescription -> String
botanLibName pkgd = "botan-" ++ botanMajorVersion pkgd

-- Eg Botan-3.14.1
botanVersionName :: PackageDescription -> String
botanVersionName pkgd = "Botan-" ++ botanVersionString pkgd

-- Eg Botan-3.14.1.tar.xz
botanTarballName :: PackageDescription -> String
botanTarballName pkgd = botanVersionName pkgd ++ ".tar.xz"

sh vrb cwd cmd args = do
    exitCode <- rawSystemProc vrb $ (proc cmd args) { cwd = Just (getSymbolicPath cwd) }
    case exitCode of
        ExitSuccess -> return ()
        ExitFailure _ -> die' vrb
            $ "Failed command: CWD=" ++ show cwd
            ++ " CMD=" ++ cmd
            ++ " ARGS=" ++ show args

-- NOTE: Unlike the tar executable, the tar package has no stripComponents or
-- compression
extractTarXz :: FilePath -> FilePath -> IO ()
extractTarXz src dest = do
    zipped <- ByteString.readFile src
    let tar = Lzma.decompress zipped
        entries = Tar.read tar
    Tar.unpack dest entries

botanConfHook
    :: (GenericPackageDescription, HookedBuildInfo)
    -> ConfigFlags
    -> IO LocalBuildInfo
botanConfHook (gpd, hbi) flags = do

    lbi <- confHook simpleUserHooks (gpd, hbi) flags

    let pkgd = packageDescription gpd
        vrb         = fromFlag (configVerbosity flags)
        note msg    = notice vrb $ "[Botan C] " ++ msg
        mkdir       = createDirectoryIfMissingVerbose vrb True . getSymbolicPath

    note $ "Finding version"

    let bvstr       = botanVersionString pkgd
        bvname      = botanVersionName pkgd
        btname      = botanTarballName pkgd

    note $ "Found version: " ++ bvstr
        
    let root        = makeSymbolicPath $ packageRoot (configCommonFlags flags)
        vendor      = root </> makeRelativePathEx "vendor"
        tarball     = vendor </> makeRelativePathEx btname
        tarsig      = tarball <.> "asc"

    note $ "Found tarball: " ++ btname

    let build       = buildDir lbi
        csrc        = build </> makeRelativePathEx "cbits-src"
        cbuild      = build </> makeRelativePathEx "cbits-build"
        cstage      = build </> makeRelativePathEx "cbits-stage"
        script      = csrc </> makeRelativePathEx bvname </> makeRelativePathEx "configure.py"


    note $ "Extracting tarball to: " ++ getSymbolicPath csrc
    
    scriptExists <- doesFileExist (getSymbolicPath script)
    unless scriptExists $ do
        mkdir csrc
        -- Old manual call to tar - windows might not have tar installed
        -- sh vrb root "tar"
        --     [ "-xf", getSymbolicPath tarball
        --     , "--strip-components=1"
        --     , "-C", getSymbolicPath csrc
        --     ]
        -- So I have switched to the tar package
        extractTarXz (getSymbolicPath tarball) (getSymbolicPath csrc)


    absScript <- makeAbsolute (getSymbolicPath script)
    absCstage <- makeAbsolute (getSymbolicPath cstage)

    -- TODO: Forward options starting with 'botan-'
    -- isWasm = case hostPlatform lbi of
    --     Platform (OtherArch "wasm32") _ -> True
    --     Platform _ (OtherOS "wasi")     -> True
    --     _                               -> False
    -- NOTE: If isWasm, then according to build instructions:
    --      archArgs = [ "--cpu=wasm", "--os=emscripten" ]
    -- TODO: WASM SUPPORT (will need to split archArgs / ccArgs)
    let archArgs = case buildOS of -- NOTE: Should probably be hostPlatform lbi instead of buildOS (for cross-compilation to wasm)
            Windows -> [ "--os=mingw", "--cc=gcc" ]
            _       -> []
        scriptArgs =
            [ "--prefix=" ++ absCstage -- NOTE: Might need toPosixPath
            , "--libdir=lib"
            , "--no-install-python-module"
            , "--without-include-namespace"
            , "--without-documentation"
            ]

    note $ "Configuring"

    mkdir cbuild
    mkdir cstage
    sh vrb cbuild "python3" (absScript : archArgs ++ scriptArgs)

    note $ "Building"

    let blname      = botanLibName pkgd
        libs        = cstage </> makeRelativePathEx "lib"
        includes    = cstage </> makeRelativePathEx "include"
        staticLib   = makeRelativePathEx $ "lib" ++ blname ++ ".a"
        sharedLib   = makeRelativePathEx $ "lib" ++ blname ++ case buildOS of -- Probably should be hostPlatform when cross-compiling to wasm
            OSX     -> ".dylib"
            Windows -> ".dll"
            _       -> ".so"
        -- NOTE: Windows / MinGW supports make? Otherwise Windows needs nmake or ninja
        buildTool = case buildOS of
            _ -> "make" -- NOTE: Windows might need to check for mingw32-make instead (can use withPrograms lbi to check?)
        buildArgs = case buildOS of
            _ -> [ "-j4", "install" ] -- NOTE: max -j overheats my laptop

    staticExistsAlready <- doesFileExist (getSymbolicPath $ libs </> staticLib)
    sharedExistsAlready <- doesFileExist (getSymbolicPath $ libs </> sharedLib)

    unless (staticExistsAlready || sharedExistsAlready) $ do
        sh vrb cbuild buildTool buildArgs 

    note $ "Updating build info"

    absLibs <- makeAbsolute (getSymbolicPath libs)
    absIncludes <- makeAbsolute (getSymbolicPath includes)

    let systemLibs = case hostPlatform lbi of
            -- NOTE: These lists of requires system libraries was generated, and needs to be checked
            Platform _ Windows -> [ "c++", "ws2_32", "crypt32", "advapi32", "bcrypt", "user32" ] -- or stdc++?
            Platform _ OSX     -> [ "c++" ]
            Platform _ Linux   -> [ "stdc++", "pthread", "dl" ]
            _            -> []
        extraInfo = emptyBuildInfo
            { extraLibs    = blname : systemLibs
            , extraLibDirs = [ makeSymbolicPath absLibs ]
            , includeDirs  = [ makeSymbolicPath absIncludes ]
            }
        lbi' = lbi
            { localPkgDescr = updatePackageDescription
                (Just extraInfo, [])
                (localPkgDescr lbi)
            }
    
    note "Configuration complete"

    pure lbi'
