# DiaochanBox Builder

Builds Windows x64 and macOS arm64 from an authenticated dispatch. Only repository-owner dispatches on `main` run the workflow. The workflow stages both platforms in a private release and verifies the asset set before publication.

The dispatch payload is AES-GCM authenticated and encrypted. Source checkout, build output and release assets are not retained by this public repository.
