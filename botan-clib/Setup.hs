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
        btname      = botanTarballName pkgd

    note $ "Found version: " ++ bvstr
        
    let root        = makeSymbolicPath $ packageRoot (configCommonFlags flags)
        -- root        = maybe (makeSymbolicPath ".") id (flagToMaybe (configWorkingDir flags)) -- Same thing
        vendor      = root </> makeRelativePathEx "vendor"
        tarball     = vendor </> makeRelativePathEx btname
        tarsig      = tarball <.> "asc"

    note $ "Found tarball: " ++ btname

    let build       = buildDir lbi
        csrc        = build </> makeRelativePathEx "cbits-src"
        cbuild      = build </> makeRelativePathEx "cbits-build"
        cstage      = build </> makeRelativePathEx "cbits-stage"
        script      = csrc </> makeRelativePathEx "configure.py"

    note $ "Extracting tarball to: " ++ getSymbolicPath csrc
    
    scriptExists <- doesFileExist (getSymbolicPath script)
    unless scriptExists $ do
        mkdir csrc
        sh vrb root "tar"
            [ "-xf", getSymbolicPath tarball
            , "--strip-components=1"
            , "-C", getSymbolicPath csrc
            ]


    absScript <- makeAbsolute (getSymbolicPath script)
    absCstage <- makeAbsolute (getSymbolicPath cstage)

    -- TODO: Forward options starting with 'botan-'
    let scriptArgs =
            [ "--prefix=" ++ absCstage
            , "--libdir=lib"
            , "--no-install-python-module"
            , "--without-include-namespace"
            , "--without-documentation"
            ]

    note $ "Configuring"

    mkdir cbuild
    mkdir cstage
    sh vrb cbuild "python3" (absScript : scriptArgs)

    note $ "Building"

    -- TODO: Handle WASM
    let blname      = botanLibName pkgd
        libs        = cstage </> makeRelativePathEx "lib"
        includes    = cstage </> makeRelativePathEx "include" -- </> makeRelativePathEx blname
        staticLib   = makeRelativePathEx $ "lib" ++ blname ++ ".a"
        sharedLib   = makeRelativePathEx $ "lib" ++ blname ++ case buildOS of
            OSX     -> ".dylib"
            Windows -> ".dll"
            _       -> ".so"

    staticExistsAlready <- doesFileExist (getSymbolicPath $ libs </> staticLib)
    sharedExistsAlready <- doesFileExist (getSymbolicPath $ libs </> sharedLib)

    unless (staticExistsAlready || sharedExistsAlready) $ do
        sh vrb cbuild "make" ["-j4", "install"] -- NOTE: max -j overheats my laptop

    note $ "Updating build info"

    absLibs <- makeAbsolute (getSymbolicPath libs)
    absIncludes <- makeAbsolute (getSymbolicPath includes)

    let extraInfo = emptyBuildInfo
            { extraLibs    = [ "botan-3" ]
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
