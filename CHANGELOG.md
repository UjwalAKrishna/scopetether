# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog and the project uses Semantic Versioning.

## [1.0.0] - 2026-12-29

Initial release.

### Added

- HTTP and HTTPS forward proxy on 127.0.0.1 with a deny-by-default scope file
- CIDR ranges as hosts, and a check of the address each name resolves to before connecting to it
- Daily hours with an explicit time zone in time windows
- Named identities with credential injection, session refresh and replay
- WebSocket to hosts and paths in scope, with frame counts in the log
- Rate cap, concurrency cap and kill switch
- A clean stop on Ctrl-C, and on Windows also on Ctrl-Break and when the window is closed
- Append-only JSONL log with redaction, and HAR 1.2 export
- `run` to put one command behind the gateway, and a local CA per machine
