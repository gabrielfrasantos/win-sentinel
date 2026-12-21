# Changelog

## [0.1.2](https://github.com/gabrielfrasantos/win-sentinel/compare/v0.1.1...v0.1.2) (2026-12-21)


### Features

* **security:** audit elevated scheduled tasks and scan for plaintext secrets ([#16](https://github.com/gabrielfrasantos/win-sentinel/issues/16)) ([694ae44](https://github.com/gabrielfrasantos/win-sentinel/commit/694ae44b499cbcb600deadcaf983f362f49feb07))
* **security:** baseline hardening checks ([#17](https://github.com/gabrielfrasantos/win-sentinel/issues/17)) ([be9e383](https://github.com/gabrielfrasantos/win-sentinel/commit/be9e383bebb0de5f402ab71f563a7947dd316034))
* **security:** machine role (host, client, standalone) and computer name in reports ([#19](https://github.com/gabrielfrasantos/win-sentinel/issues/19)) ([93aa2be](https://github.com/gabrielfrasantos/win-sentinel/commit/93aa2bef037f12a3f3c90076dc400171861b533f))
* **security:** Remote Desktop and Tailscale exposure checks ([#15](https://github.com/gabrielfrasantos/win-sentinel/issues/15)) ([7d930c5](https://github.com/gabrielfrasantos/win-sentinel/commit/7d930c56ceb301be5796068a3f95ac95c8d761ff))
* **security:** signed updates and hardening of the elevated app (phase 4) ([#18](https://github.com/gabrielfrasantos/win-sentinel/issues/18)) ([32336d8](https://github.com/gabrielfrasantos/win-sentinel/commit/32336d8226e601a530053fba07c266b6688ad9e2))


### Bug Fixes

* launch the app elevated after install; keep CodeQL actions in sync ([#8](https://github.com/gabrielfrasantos/win-sentinel/issues/8)) ([fb61a57](https://github.com/gabrielfrasantos/win-sentinel/commit/fb61a573f98be877c01c44feff3ecbf0e031618e))


### Build System

* **deps:** Bump actions/upload-artifact from 7.0.1 to 7.0.2 ([#4](https://github.com/gabrielfrasantos/win-sentinel/issues/4)) ([375284c](https://github.com/gabrielfrasantos/win-sentinel/commit/375284cbe2e390d5db7ce83231db2f7eb24b631e))
* **deps:** Bump googleapis/release-please-action from 5.0.0 to 5.0.3 ([#14](https://github.com/gabrielfrasantos/win-sentinel/issues/14)) ([dde9f18](https://github.com/gabrielfrasantos/win-sentinel/commit/dde9f18acf8044fb315ab6f38f6e06587d09c3e8))
* **deps:** Bump softprops/action-gh-release from 3.0.3 to 3.0.6 ([#13](https://github.com/gabrielfrasantos/win-sentinel/issues/13)) ([edb778c](https://github.com/gabrielfrasantos/win-sentinel/commit/edb778cfb9b5af5b11774865e9c228e496028f0a))
* **deps:** Bump the codeql-action group with 2 updates ([#9](https://github.com/gabrielfrasantos/win-sentinel/issues/9)) ([793a0bf](https://github.com/gabrielfrasantos/win-sentinel/commit/793a0bf0142de91e34ed780791c2b5e9c6869505))

## [0.1.1](https://github.com/gabrielfrasantos/win-sentinel/compare/v0.1.0...v0.1.1) (2026-10-24)


### Features

* Windows tray app for cleanup, drivers, security and temperature, with self-update ([#1](https://github.com/gabrielfrasantos/win-sentinel/issues/1)) ([f07a41e](https://github.com/gabrielfrasantos/win-sentinel/commit/f07a41e461ff65ffa6a3c99065af7261b6052f48))


### Build System

* **deps:** Bump actions/setup-python from 7.0.0 to 7.1.0 ([#2](https://github.com/gabrielfrasantos/win-sentinel/issues/2)) ([2085246](https://github.com/gabrielfrasantos/win-sentinel/commit/208524644887c727f83f404d1c7f0522291bea4f))
