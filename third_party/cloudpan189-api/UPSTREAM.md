# Upstream source

- Repository: https://github.com/tickstep/cloudpan189-api
- Imported version: v0.1.0
- Base commit: 01def1c96b40fea27515f31e028cf93c98379238
- Local change: `cloudpan/app_login.go` uses the current PC login handshake and retains the legacy `AppLogin` token structure.

This directory is vendored as a local Go module so the parent project can build against the maintained login implementation.
