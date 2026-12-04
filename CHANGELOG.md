# Changelog

All notable changes to `zcode-gateway` will be documented in this file.

## [1.0.1] - 2026-12-05

### Fixed
- Re-captured the identity asset for ZCode desktop 4.1.2: the desktop prompt changed ("You are ZCode, an interactive agent" + new identity/harness stable block), and the upstream plan lane now silently drops requests carrying the stale 3.16.3 prompt (`200 {"code":0}` with an empty body) while non-matching clients get `405 {"code":3012}`.
- Bumped the default `X-Zcode-App-Version` / `User-Agent` to `4.1.2` and relaxed the embedded stable-prefix sanity guard to fit the shorter 4.1.2 block.

## [1.0.0] - 2026-11-07

### Added
- OpenAI (`/v1/chat/completions`) and Anthropic (`/v1/messages`) compatible gateway for ZCode Start-Plan.
- Support for GLM-5.3 and GLM-5.3-Flash.
- Fine-grained reasoning effort control (`low`, `high`, `max`) via OpenAI `reasoning_effort` parameter or model ID suffix (`:low`, `:high`, `:max`).
- Automatic `reasoning_content` extraction in both streaming deltas and non-streaming responses.
- Automatic Windows desktop installation detection for device MID (`%APPDATA%\ZCode\.updaterId`).
- Automatic local token synchronizer (`sync-token.js`).
