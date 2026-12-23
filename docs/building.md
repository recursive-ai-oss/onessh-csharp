# Building from source

    dotnet build
    dotnet test

Build output goes to `artifacts/`, or to the directory named by `ONESSH_ARTIFACTS`.

To build against a OneCrypto package from a local folder, set `OneCryptoFeed` (an MSBuild property or environment variable) to
the folder, and `OneCryptoVersion` to the package's version if it differs from the one the build names.
