# Changelog

## [1.27.0](https://github.com/kontext-security/kontext/compare/v1.26.0...v1.27.0) (2026-12-27)


### Features

* **cowork-edr:** add macOS distribution .pkg builder and OpenPGP verifier ([#841](https://github.com/kontext-security/kontext/issues/841)) ([ad129ae](https://github.com/kontext-security/kontext/commit/ad129ae489df600e1b559cf080a7245c9cd9fc56))
* **cowork-edr:** slim single-process eBPF VM sensor and dual-arch signed packager ([#829](https://github.com/kontext-security/kontext/issues/829)) ([8e632d9](https://github.com/kontext-security/kontext/commit/8e632d9bc0777eeadf2a7ebf26bcd45d02d1d82c))
* **managedstream:** report endpoint-local health counters on device.health ([#832](https://github.com/kontext-security/kontext/issues/832)) ([8c1b755](https://github.com/kontext-security/kontext/commit/8c1b7557953462ba9ba7b1adac8cad5a21f5411a))
* **policy:** acknowledge verified Cedar activation from the endpoint ([#839](https://github.com/kontext-security/kontext/issues/839)) ([693fa0a](https://github.com/kontext-security/kontext/commit/693fa0a9e42c97fb2d4a8d5a22133c801cb44857))


### Bug Fixes

* **cowork-edr:** align sig expiry (180d + key bound), args format, and stderr diagnostics with Partner Guide v1.10 ([#834](https://github.com/kontext-security/kontext/issues/834)) ([ecea2d8](https://github.com/kontext-security/kontext/commit/ecea2d8bac958790a318a64e0d1342aac2b275bb))
* **cowork-edr:** drain queued telemetry within the shutdown deadline ([#846](https://github.com/kontext-security/kontext/issues/846)) ([0996741](https://github.com/kontext-security/kontext/commit/099674147f5a222a8f20e94a59b9dfcbc8a3fd6d))
* **cowork-edr:** preserve uploads during renewal and harden sensor startup ([#842](https://github.com/kontext-security/kontext/issues/842)) ([3d790bf](https://github.com/kontext-security/kontext/commit/3d790bf144921240186864d2832f4d324160f6ae))
* **cowork-edr:** renew credentials and verify fresh sensor startup ([#838](https://github.com/kontext-security/kontext/issues/838)) ([7e70485](https://github.com/kontext-security/kontext/commit/7e70485c48894bf01dc5b93f52dc9e2602ef67ba))
* **cowork-edr:** resolve relative EnrolmentTokenFile path in stage-windows.ps1 ([#835](https://github.com/kontext-security/kontext/issues/835)) ([18d763c](https://github.com/kontext-security/kontext/commit/18d763c203326252db61e8f5f88cb8e022ae8345))
* **deps:** bump Go to 1.26.12 for net/http stdlib CVEs ([#833](https://github.com/kontext-security/kontext/issues/833)) ([3b6769f](https://github.com/kontext-security/kontext/commit/3b6769fbef66a8d9220080888a27fd8cc6a65a70))

## [1.26.0](https://github.com/kontext-security/kontext/compare/v1.25.0...v1.26.0) (2026-12-01)


### Features

* **plugin:** add the Kontext plugin for sessions Claude hosts ([#822](https://github.com/kontext-security/kontext/issues/822)) ([c40395b](https://github.com/kontext-security/kontext/commit/c40395bd5a63b090094aecb48fce190db49bdf3d))
* **release:** attach the Claude plugin package to every release ([#824](https://github.com/kontext-security/kontext/issues/824)) ([3b1676f](https://github.com/kontext-security/kontext/commit/3b1676f37f55609449177c04013575a3d8a6ae41))

## [1.25.0](https://github.com/kontext-security/kontext/compare/v1.24.1...v1.25.0) (2026-11-30)


### Features

* **agentauthority:** honor HTTP hook allowlists from every settings file ([#803](https://github.com/kontext-security/kontext/issues/803)) ([341a6d1](https://github.com/kontext-security/kontext/commit/341a6d14e978da1742ab444e4f78f3d05cfb00b4))
* **agentauthority:** inventory hooks that skills and subagents declare ([#806](https://github.com/kontext-security/kontext/issues/806)) ([c277e6b](https://github.com/kontext-security/kontext/commit/c277e6bf1a0acc2457ce908a730cd31fe78f7687))
* **agentauthority:** scan every Claude Code hook and whether it can run ([#797](https://github.com/kontext-security/kontext/issues/797)) ([da468f3](https://github.com/kontext-security/kontext/commit/da468f32252a4e8599617a4553d0f1e578904525))
* **compaction:** report partial read-backs for file Reads ([#792](https://github.com/kontext-security/kontext/issues/792)) ([93921aa](https://github.com/kontext-security/kontext/commit/93921aae125382ed922b1c2e420e7c86476db262))
* **endpointconfig:** negotiate response version 6 and read the hook inventory switch ([#796](https://github.com/kontext-security/kontext/issues/796)) ([69b69b2](https://github.com/kontext-security/kontext/commit/69b69b26c8575b618b8b5737d9d85a0f9f0f7367))
* **endpointconfig:** read the desired hook state from config v7 ([#813](https://github.com/kontext-security/kontext/issues/813)) ([1faae1b](https://github.com/kontext-security/kontext/commit/1faae1b17d6995a58294a0e1e3b21a4cb7341103))
* **managedobserve:** record hook runtime evidence and add kontext hooks verify ([#805](https://github.com/kontext-security/kontext/issues/805)) ([a427d05](https://github.com/kontext-security/kontext/commit/a427d0523cb2b1aa361ccba6d09406818ba54769))
* **managedobserve:** report hook inventory while endpoint config turns it on ([#798](https://github.com/kontext-security/kontext/issues/798)) ([e0d7735](https://github.com/kontext-security/kontext/commit/e0d77350ebc15768e20758397e047a7c7f76dcf9))
* **managedobserve:** rescan hooks within seconds of a config change ([#807](https://github.com/kontext-security/kontext/issues/807)) ([04f82b1](https://github.com/kontext-security/kontext/commit/04f82b10721dfb3788c11146394437ec8d89f0df))
* **managedobserve:** upload when a turn ends ([#818](https://github.com/kontext-security/kontext/issues/818)) ([fac34eb](https://github.com/kontext-security/kontext/commit/fac34ebbd43f117fac85450989d30c35f4245387))
* **managedstream:** detect hook changes between scans ([#804](https://github.com/kontext-security/kontext/issues/804)) ([e09a4b5](https://github.com/kontext-security/kontext/commit/e09a4b58c313181b907d2d6163bfaa263f1d85f2))
* **managedstream:** mark the sessions of a cloud session as cloud ([#821](https://github.com/kontext-security/kontext/issues/821)) ([c0380d8](https://github.com/kontext-security/kontext/commit/c0380d864a4502ef77302db77d14b5ab9926d14f))
* **managedstream:** report the Claude account of the endpoint's user ([#819](https://github.com/kontext-security/kontext/issues/819)) ([bd177b8](https://github.com/kontext-security/kontext/commit/bd177b87eba8ee6e3553f39604d9ead6753999b1))
* **redaction:** read client passwords with a shell lexer (ENG-1107) ([#802](https://github.com/kontext-security/kontext/issues/802)) ([1d1b000](https://github.com/kontext-security/kontext/commit/1d1b000024abae0d441470879ca2b5ec90d0813d))


### Bug Fixes

* **agentauthority:** read hook token shapes from the shared ruleset ([#799](https://github.com/kontext-security/kontext/issues/799)) ([9a72e18](https://github.com/kontext-security/kontext/commit/9a72e18cf0e54d36f9fdec76bd1514a52618c468))
* **agent:** record Cowork cloud tasks as Cowork ([#817](https://github.com/kontext-security/kontext/issues/817)) ([f1ff654](https://github.com/kontext-security/kontext/commit/f1ff6548288a0aa71dc89c40b530795eef9038fd))
* **antigravitytools:** strip the -xhigh effort suffix from model ids ([#815](https://github.com/kontext-security/kontext/issues/815)) ([176f236](https://github.com/kontext-security/kontext/commit/176f23601f5a40d628a7f4ee64734a94a152c499))
* **configwatch:** refuse links at every watch and rescan after new watches ([#811](https://github.com/kontext-security/kontext/issues/811)) ([00d4af7](https://github.com/kontext-security/kontext/commit/00d4af77e8255f3388b6c7f54a2777d04a524f98))
* **doctor:** include the unsupported-mode warning in doctor --json ([#790](https://github.com/kontext-security/kontext/issues/790)) ([a0c3114](https://github.com/kontext-security/kontext/commit/a0c3114c5a58d1dbba502f52942cd17616b662a4))
* **doctor:** one process liveness check on Windows, for doctor and the profile claim ([#791](https://github.com/kontext-security/kontext/issues/791)) ([65c61dd](https://github.com/kontext-security/kontext/commit/65c61dd400e03b8ea7cd5dc8893b1beb251468b9))
* **endpointconfig:** read the settings again after the first accepted post ([#816](https://github.com/kontext-security/kontext/issues/816)) ([4df656f](https://github.com/kontext-security/kontext/commit/4df656f23ff03fd97460b7d297069ce01a1c8609))
* **guard:** record the same provider every time for a command that names two ([#789](https://github.com/kontext-security/kontext/issues/789)) ([488867e](https://github.com/kontext-security/kontext/commit/488867e86aa750ff9722fab8b021c4176d933a74))
* **runtimehost:** make no session folder for a host with a named socket ([#785](https://github.com/kontext-security/kontext/issues/785)) ([1a02dc0](https://github.com/kontext-security/kontext/commit/1a02dc023fdc2d2af51d62d8a408aeb0d913ee50))
* **setup:** catch a dangling Codex hooks link before setup writes anything ([#788](https://github.com/kontext-security/kontext/issues/788)) ([73463b2](https://github.com/kontext-security/kontext/commit/73463b21c2f84fe801b0fb5b64afcf71d192b709))

## [1.24.1](https://github.com/kontext-security/kontext/compare/v1.24.0...v1.24.1) (2026-11-14)


### Features

* **windows:** kontext update installs a release over a running install ([#782](https://github.com/kontext-security/kontext/issues/782)) ([b720120](https://github.com/kontext-security/kontext/commit/b7201201ed82bbadb9935079d50b891e837a3cfd))


### Bug Fixes

* **inventory:** redact a path with spaces in a Bash grant ([#778](https://github.com/kontext-security/kontext/issues/778)) ([220983d](https://github.com/kontext-security/kontext/commit/220983df05998b61058f10479a43e3859f25d326))
* **windows:** setup and whoami help name the PC ([#777](https://github.com/kontext-security/kontext/issues/777)) ([545aa76](https://github.com/kontext-security/kontext/commit/545aa76d087c1c84e880df672d20ac2908173847))

## [1.24.0](https://github.com/kontext-security/kontext/compare/v1.23.1...v1.24.0) (2026-11-13)


### Features

* **inventory:** the scan reads agent configuration on Windows ([#769](https://github.com/kontext-security/kontext/issues/769)) ([7d6e54b](https://github.com/kontext-security/kontext/commit/7d6e54b4f01571439ce3a8f35c43e3dbd5a5ca43))
* **release:** a release carries Windows MSIs ([#771](https://github.com/kontext-security/kontext/issues/771)) ([0e949c7](https://github.com/kontext-security/kontext/commit/0e949c719b9fba8c5f7d6cee2dab636fd1c9c60f))
* **release:** Windows zips with kontext.exe and kontextw.exe ([#766](https://github.com/kontext-security/kontext/issues/766)) ([0446bc8](https://github.com/kontext-security/kontext/commit/0446bc8f2fe3523528c4c247a5e36b7ef371aa23))
* **setup:** kontext setup for one user on Windows ([#755](https://github.com/kontext-security/kontext/issues/755)) ([d0e353d](https://github.com/kontext-security/kontext/commit/d0e353d0fe6a05a46cf7477bf0ccf4904f2678e4))
* **windows:** Codex hooks on a user install ([#764](https://github.com/kontext-security/kontext/issues/764)) ([5bcdab9](https://github.com/kontext-security/kontext/commit/5bcdab90357c90e01be348c8a18751b9f7645ef6))


### Bug Fixes

* **doctor:** a daemon that has just started is not judged by the last daemon's heartbeat ([#765](https://github.com/kontext-security/kontext/issues/765)) ([7ef7733](https://github.com/kontext-security/kontext/commit/7ef77337b874ed33ad19468bb0514456aaf41990))
* **guard:** send prompts and Merlin review context only on Full tool calls and prompts ([#773](https://github.com/kontext-security/kontext/issues/773)) ([c8f1527](https://github.com/kontext-security/kontext/commit/c8f15273aa58a2ae69edf3af4a9879fe1434ae21))
* **shellprojection:** worst-case GitHub facts for commands that cannot be read ([#767](https://github.com/kontext-security/kontext/issues/767)) ([9330252](https://github.com/kontext-security/kontext/commit/9330252cd3a732022ac2d56f1e95099cd472936b))
* **windows:** a daemon start and stop that hold up beside other installs ([#756](https://github.com/kontext-security/kontext/issues/756)) ([1c3cf1b](https://github.com/kontext-security/kontext/commit/1c3cf1b67d82c5457369131726f0ba181311ad53))
* **windows:** setup and uninstall say what they did, in their own words ([#757](https://github.com/kontext-security/kontext/issues/757)) ([7ae503a](https://github.com/kontext-security/kontext/commit/7ae503a8fe346e2205fc0282b2a9c29689838e74))

## [1.23.1](https://github.com/kontext-security/kontext/compare/v1.23.0...v1.23.1) (2026-11-12)


### Bug Fixes

* **hooks:** run system scope without a home folder ([#760](https://github.com/kontext-security/kontext/issues/760)) ([76eb198](https://github.com/kontext-security/kontext/commit/76eb198efb75ffd17fdd2f457072249cfad0f099))
* **hooks:** wire Antigravity on organization-managed Macs, and fail a test for any agent wired for self-serve only ([#762](https://github.com/kontext-security/kontext/issues/762)) ([80deb91](https://github.com/kontext-security/kontext/commit/80deb91c8ccb8f66a7e3b79439388749558c6272))
* **inventory:** find the Claude Code that Claude Desktop bundles ([#763](https://github.com/kontext-security/kontext/issues/763)) ([4c19334](https://github.com/kontext-security/kontext/commit/4c193349e3876ec27ef20264afb8d2d96bb922c9))

## [1.23.0](https://github.com/kontext-security/kontext/compare/v1.22.1...v1.23.0) (2026-11-11)


### Features

* **kestrel:** add Impact advisory pilot at the 1% setting ([#751](https://github.com/kontext-security/kontext/issues/751)) ([0d213cc](https://github.com/kontext-security/kontext/commit/0d213ccd087fbc54c3d6b4de2a9b7089ded0d4e4))


### Bug Fixes

* **agentinventory:** find programs in the install folders on Windows ([#742](https://github.com/kontext-security/kontext/issues/742)) ([1fd86a8](https://github.com/kontext-security/kontext/commit/1fd86a803c37ec402346aa76fc883b04efbb7231))
* **busyfile:** keep the daemon's state files usable on Windows ([#749](https://github.com/kontext-security/kontext/issues/749)) ([7f1c731](https://github.com/kontext-security/kontext/commit/7f1c731d95ba3da19879ce277f5fb2d6f0c488c0))
* **cedarpolicy:** ask again after a timed-out token lookup ([#746](https://github.com/kontext-security/kontext/issues/746)) ([2d9f2b5](https://github.com/kontext-security/kontext/commit/2d9f2b570bcd913c893f55b7a0b0a34b7e6e8026))
* **deps:** bump Go to 1.26.11 for GO-2026-6859 ([#748](https://github.com/kontext-security/kontext/issues/748)) ([16828a5](https://github.com/kontext-security/kontext/commit/16828a5b3587a4d60358a1a2189523fab5a9be0c))
* **managedconfig:** lock the managed config for its writers on Windows ([#736](https://github.com/kontext-security/kontext/issues/736)) ([a8e41c5](https://github.com/kontext-security/kontext/commit/a8e41c583e7efec529cda4498822fc3b758435d9))
* **mcpconfig:** find a project's MCP servers on Windows ([#743](https://github.com/kontext-security/kontext/issues/743)) ([4eb5ea0](https://github.com/kontext-security/kontext/commit/4eb5ea01102c3ca09af48298c2525bd9614ae06d))
* **shellprojection:** close six shell-parsing gaps ([#744](https://github.com/kontext-security/kontext/issues/744)) ([989c58f](https://github.com/kontext-security/kontext/commit/989c58f6a8de28beecc8346f07298e87fcf20969))
* **shellprojection:** keep oversized shell calls evaluable ([#735](https://github.com/kontext-security/kontext/issues/735)) ([0c08546](https://github.com/kontext-security/kontext/commit/0c08546389b42eca7e91fadad2fb19dcc58b3088))
* **turns:** keep turns that start in the same instant in their sequence ([#740](https://github.com/kontext-security/kontext/issues/740)) ([b14b96a](https://github.com/kontext-security/kontext/commit/b14b96a53b579cec31caad930a3d8eeef848ac1c))

## [1.22.1](https://github.com/kontext-security/kontext/compare/v1.22.0...v1.22.1) (2026-11-10)


### Bug Fixes

* **turns:** recover missed prompts from agent transcripts ([#733](https://github.com/kontext-security/kontext/issues/733)) ([e9a106f](https://github.com/kontext-security/kontext/commit/e9a106f6c9dc4592b3ffa96422d5e297f0ede3b7))

## [1.22.0](https://github.com/kontext-security/kontext/compare/v1.21.1...v1.22.0) (2026-11-09)


### Features

* **managedconfig:** read the install token from HKLM on Windows ([#712](https://github.com/kontext-security/kontext/issues/712)) ([9feb443](https://github.com/kontext-security/kontext/commit/9feb44329684bcb6a0a372c3c2de310100d331ba))


### Bug Fixes

* **hooks:** install the agent hooks on Windows ([#711](https://github.com/kontext-security/kontext/issues/711)) ([9bc78dc](https://github.com/kontext-security/kontext/commit/9bc78dc4a0819bdaf2593704dcab31b5c2de0fd9))
* **installation:** keep an organization-managed identity per user on Windows ([#728](https://github.com/kontext-security/kontext/issues/728)) ([dac2f48](https://github.com/kontext-security/kontext/commit/dac2f48aba4015a3dba8ef38e343f9eeb54738e3))
* **inventory:** stop two false health results ([#732](https://github.com/kontext-security/kontext/issues/732)) ([65019a2](https://github.com/kontext-security/kontext/commit/65019a21d69c153360ddf77f7fc6ae1aabf0ee54))
* **managedobserve:** hold a fresh endpoint's first tool calls until its policy arrives ([#715](https://github.com/kontext-security/kontext/issues/715)) ([15eaab4](https://github.com/kontext-security/kontext/commit/15eaab416434148eb10b0e706a6f03e91c732235))

## [1.21.1](https://github.com/kontext-security/kontext/compare/v1.21.0...v1.21.1) (2026-11-09)


### Bug Fixes

* **inventory:** accept kubeconfigs with repeated keys ([#726](https://github.com/kontext-security/kontext/issues/726)) ([434237b](https://github.com/kontext-security/kontext/commit/434237b1283d37d6e06ccab0b7f9daf873369653))

## [1.21.0](https://github.com/kontext-security/kontext/compare/v1.20.0...v1.21.0) (2026-11-09)


### Features

* **hooks:** skip self-serve hooks for agents a scan is sure are absent ([#722](https://github.com/kontext-security/kontext/issues/722)) ([dc0ed3f](https://github.com/kontext-security/kontext/commit/dc0ed3f1596b110dfb62c4da8205215f74606856))
* **inventory:** report per-source scan outcomes and install evidence ([#720](https://github.com/kontext-security/kontext/issues/720)) ([02ce594](https://github.com/kontext-security/kontext/commit/02ce594a563730e21d3e801ac92cb3400dbae692))
* **inventory:** upload source outcomes and keep them until acknowledged ([#721](https://github.com/kontext-security/kontext/issues/721)) ([5962b22](https://github.com/kontext-security/kontext/commit/5962b22baf94b8a962f0cda52b9424c4b841aaf7))


### Bug Fixes

* **inventory:** close gaps found in review of source scans ([#723](https://github.com/kontext-security/kontext/issues/723)) ([aa02d7f](https://github.com/kontext-security/kontext/commit/aa02d7f75773019892e835ecbd1cf9f4e8b72cba))

## [1.20.0](https://github.com/kontext-security/kontext/compare/v1.19.0...v1.20.0) (2026-11-08)


### Features

* **agent:** record and enforce Antigravity tool calls ([#714](https://github.com/kontext-security/kontext/issues/714)) ([062016a](https://github.com/kontext-security/kontext/commit/062016aa3c4c0a95291f0fc740cde69de645f2d7))


### Bug Fixes

* **cedarpolicy:** keep enforcing through a short run of policy 401s (ENG-978) ([#719](https://github.com/kontext-security/kontext/issues/719)) ([9102408](https://github.com/kontext-security/kontext/commit/91024085f568cff302f885119ecfe7a5f3a51dac))
* **daemon:** serve the hook socket before the step-safety model loads ([#710](https://github.com/kontext-security/kontext/issues/710)) ([20064eb](https://github.com/kontext-security/kontext/commit/20064eb62248588bca1cc269cfad383d4c897a09))
* **managedobserve:** refresh the policy right after a fresh endpoint's first accepted post ([#708](https://github.com/kontext-security/kontext/issues/708)) ([debbda3](https://github.com/kontext-security/kontext/commit/debbda3bcec95dedbfa89ab88af1efbf88de3bca))

## [1.19.0](https://github.com/kontext-security/kontext/compare/v1.18.0...v1.19.0) (2026-11-05)


### Features

* **kestrel:** shadow-score parsed AWS operations ([#703](https://github.com/kontext-security/kontext/issues/703)) ([300641f](https://github.com/kontext-security/kontext/commit/300641f1af079eb2fd648635a795ba36066addde))
* **merlin:** remove restrictive V3 eligibility gates ([#701](https://github.com/kontext-security/kontext/issues/701)) ([348e334](https://github.com/kontext-security/kontext/commit/348e33441f49f4eed1458564759b84de3bd6f27f))


### Bug Fixes

* **cloudhttp:** reach the cloud through the manual proxies set in macOS ([#694](https://github.com/kontext-security/kontext/issues/694)) ([1a700d0](https://github.com/kontext-security/kontext/commit/1a700d0da065ef694e8f77458b6c5f0b058121d9))
* **codexproxy:** make disable stick, cap the job's log, and stop a session on a dead route ([#705](https://github.com/kontext-security/kontext/issues/705)) ([7555bb5](https://github.com/kontext-security/kontext/commit/7555bb58ee307c6cceb06505614760bf33bb630a))
* **managedobserve:** write queued records on a stop, within a deadline ([#702](https://github.com/kontext-security/kontext/issues/702)) ([5aa3131](https://github.com/kontext-security/kontext/commit/5aa313197c20b89557056021df27dd1464feef38))

## [1.18.0](https://github.com/kontext-security/kontext/compare/v1.17.1...v1.18.0) (2026-11-04)


### Features

* **codexproxy:** a per-endpoint switch for Codex on Mac, and route reports ([#692](https://github.com/kontext-security/kontext/issues/692)) ([b9ced9c](https://github.com/kontext-security/kontext/commit/b9ced9cae362418b1d78b055d96de66b51441157))
* **codexproxy:** compact Codex code mode results through a local proxy ([#681](https://github.com/kontext-security/kontext/issues/681)) ([9758f15](https://github.com/kontext-security/kontext/commit/9758f1548a94535590e996efd4676694f7e2da7b))
* **managedobserve:** add tool output compaction ([#665](https://github.com/kontext-security/kontext/issues/665)) ([8085484](https://github.com/kontext-security/kontext/commit/8085484925c5f9d148787e7965278c9769267885))


### Bug Fixes

* **macos:** sign and notarize macOS releases as CoBrowser Technology GmbH (Team `GB932D44Y3`) ([#689](https://github.com/kontext-security/kontext/issues/689)) ([10c76c4](https://github.com/kontext-security/kontext/commit/10c76c43080e3b54277d07544a1b5379badcd58a))
* **claudemanaged:** take Claude Code's managed paths from the platform layer ([#677](https://github.com/kontext-security/kontext/issues/677)) ([a439b80](https://github.com/kontext-security/kontext/commit/a439b8085decf210c3c81d55596b04a4835d0317))
* **codexmanaged:** count Codex's system hooks only if a user couldn't have written them ([#685](https://github.com/kontext-security/kontext/issues/685)) ([8cc8afb](https://github.com/kontext-security/kontext/commit/8cc8afb8195f84b1531db6aa1e3406ef20b04cb4))
* **codexproxy:** fail open when Codex's route can't work, and leave admin routes alone ([#691](https://github.com/kontext-security/kontext/issues/691)) ([e629a1e](https://github.com/kontext-security/kontext/commit/e629a1ec9ad17920b11dacdbc4613c68ede8018b))
* **codexroute:** give the Codex proxy job the manual proxies set in macOS ([#693](https://github.com/kontext-security/kontext/issues/693)) ([effd197](https://github.com/kontext-security/kontext/commit/effd197dd1702ee0ca43862aefe83724b4c091eb))
* **guard:** stop the MCP config warm-up when the server closes ([#664](https://github.com/kontext-security/kontext/issues/664)) ([f6d6656](https://github.com/kontext-security/kontext/commit/f6d66561d3484ac641dab8023f12766b562207c4))
* **hookinstall:** take Codex's system folder from the platform layer ([#684](https://github.com/kontext-security/kontext/issues/684)) ([7847936](https://github.com/kontext-security/kontext/commit/7847936fdbdf99f97a31333353aedbe6fe297c3e))
* **hooks:** stop Codex running Kontext hooks twice when machine-wide hooks exist ([#672](https://github.com/kontext-security/kontext/issues/672)) ([58c64d0](https://github.com/kontext-security/kontext/commit/58c64d0640199f6c01a7a6de08dd1719d76aa3b0))
* **ledger:** order annotation export cursors by time, not RFC3339Nano text ([#670](https://github.com/kontext-security/kontext/issues/670)) ([ed79c67](https://github.com/kontext-security/kontext/commit/ed79c67fc193a66a85f755c3988c02606daed7ac))
* **ledger:** stop dropping annotations whose action was not exported yet ([#679](https://github.com/kontext-security/kontext/issues/679)) ([3a474f3](https://github.com/kontext-security/kontext/commit/3a474f36c621a156b0a0de49904a17c7b454375b))
* **managedconfig:** ignore a system file that can't be an administrator's ([#688](https://github.com/kontext-security/kontext/issues/688)) ([7b0d4b7](https://github.com/kontext-security/kontext/commit/7b0d4b73aa6babf0c0b2fbe9906cad566a5aadac))
* **managedconfig:** refuse a system config on Windows that a user could have written ([#680](https://github.com/kontext-security/kontext/issues/680)) ([538a059](https://github.com/kontext-security/kontext/commit/538a059c40dee75812ea3cba14904588cbed64d0))
* **managedobserve:** allow one daemon per socket, on every OS ([#696](https://github.com/kontext-security/kontext/issues/696)) ([f4043de](https://github.com/kontext-security/kontext/commit/f4043def1fe3709e6e61f6135e53a93e5bcadb4d))
* **managedobserve:** retry a dropped RPC that macOS reports as ENOTCONN ([#675](https://github.com/kontext-security/kontext/issues/675)) ([ab346d8](https://github.com/kontext-security/kontext/commit/ab346d86b4090b5ea83417a396d80a51c1b15f89))
* **managedobserve:** retry a dropped RPC that Windows reports with a Winsock errno ([#676](https://github.com/kontext-security/kontext/issues/676)) ([f0b0e32](https://github.com/kontext-security/kontext/commit/f0b0e3289b54291d979ccf7f19b70d5ee4fd6f00))
* **managedobserve:** retry a dropped RPC whose dial finds the socket file gone ([#678](https://github.com/kontext-security/kontext/issues/678)) ([379fdbe](https://github.com/kontext-security/kontext/commit/379fdbe72041082192a5f69aca9d3be18dfe23ca))
* **managedobserve:** rewrite annotation timestamps after the hook socket is up ([#697](https://github.com/kontext-security/kontext/issues/697)) ([17741bd](https://github.com/kontext-security/kontext/commit/17741bdbb1e22fc1f317c798365263ffe70cc79c))
* **mcpconfig:** read Claude Code's managed MCP file where each OS keeps it ([#683](https://github.com/kontext-security/kontext/issues/683)) ([58ecd77](https://github.com/kontext-security/kontext/commit/58ecd777bafc6aa6d1732c65ef532e8160641a1f))
* **platform:** name Kontext's directories per OS, keep the socket per user ([#673](https://github.com/kontext-security/kontext/issues/673)) ([6a0c2ef](https://github.com/kontext-security/kontext/commit/6a0c2ef86d0653477a0e0bd1b2e67187393817b4))
* **shell:** keep the provider host of a URL with a computed part ([#666](https://github.com/kontext-security/kontext/issues/666)) ([f9a5c80](https://github.com/kontext-security/kontext/commit/f9a5c808f3fd3dd43b0c587282e6c04d12f99ad8))
* **sqlite:** open the store read-only from any path, on Windows too ([#690](https://github.com/kontext-security/kontext/issues/690)) ([9fb6e41](https://github.com/kontext-security/kontext/commit/9fb6e4169bbd9d07f10ec1b53986d033ca2afca1))
* **sqlite:** order sessions by created_at time, not its text ([#669](https://github.com/kontext-security/kontext/issues/669)) ([086c9e9](https://github.com/kontext-security/kontext/commit/086c9e91606a2f5846ef5b421e44e198782e6459))
* **tooloutput:** keep secrets out of compaction requests (ENG-907) ([#695](https://github.com/kontext-security/kontext/issues/695)) ([239c3b9](https://github.com/kontext-security/kontext/commit/239c3b94c817e14343807cab4fcc330f0f823b44))
* **tooloutput:** prune saved outputs by session and cap their total size ([#682](https://github.com/kontext-security/kontext/issues/682)) ([741b384](https://github.com/kontext-security/kontext/commit/741b384da8525e23d69036735e98127629f5ecec))


### Performance Improvements

* **ledger:** export pages seek to their cursor instead of walking the index ([#671](https://github.com/kontext-security/kontext/issues/671)) ([43fa4d5](https://github.com/kontext-security/kontext/commit/43fa4d5da76e468acde4fa099267815d4e6a3191))


## [1.17.1](https://github.com/kontext-security/kontext/compare/v1.17.0...v1.17.1) (2026-10-29)


### Bug Fixes

* **hooks:** tell the user when Codex has not trusted the Kontext hooks ([#658](https://github.com/kontext-security/kontext/issues/658)) ([b3a50bb](https://github.com/kontext-security/kontext/commit/b3a50bb27f5cad2504d4bf2c20678fb0eeff09e8))
* **managedobserve:** doctor stops repeating an update failure the user already fixed with brew trust ([#662](https://github.com/kontext-security/kontext/issues/662)) ([dd71806](https://github.com/kontext-security/kontext/commit/dd71806ae2f22bafb71cc3b70f53db8f5f5ec068))
* **managedobserve:** never trust the Kontext tap for the user on Homebrew 7 ([#657](https://github.com/kontext-security/kontext/issues/657)) ([94537a1](https://github.com/kontext-security/kontext/commit/94537a1aae4dca5ef7d37920fc8429a1741cdbf5))
* **setup:** calmer first-run output for a new self-serve user ([#659](https://github.com/kontext-security/kontext/issues/659)) ([4e1c2fc](https://github.com/kontext-security/kontext/commit/4e1c2fcd3cb6e3caee3463bbdf9485b9ec75b824))

## [1.17.0](https://github.com/kontext-security/kontext/compare/v1.16.1...v1.17.0) (2026-10-29)


### Features

* **hooks:** self-serve installs hooks in the user's home, without sudo ([#650](https://github.com/kontext-security/kontext/issues/650)) ([af77e15](https://github.com/kontext-security/kontext/commit/af77e158b935ef2b6e8babf378968041fac14850))
* **managedobserve:** keep self-serve hooks complete without admin prompts ([#651](https://github.com/kontext-security/kontext/issues/651)) ([44f0043](https://github.com/kontext-security/kontext/commit/44f0043cc8f7b8b15f3ba9e09f8ff474254a4b65))


### Bug Fixes

* **agentauthority:** start the stat walk at the path's volume ([#634](https://github.com/kontext-security/kontext/issues/634)) ([89c887a](https://github.com/kontext-security/kontext/commit/89c887a89c4d03bbeb5d079bead12e046aa68671))
* **localruntime,managedobserve:** per-user socket directories on Windows ([#635](https://github.com/kontext-security/kontext/issues/635)) ([8a30017](https://github.com/kontext-security/kontext/commit/8a30017885748a515381c66781354c89b1fcaf7f))
* **managedobserve:** self-serve updater checks soon after start and by wall clock ([#652](https://github.com/kontext-security/kontext/issues/652)) ([f9d7919](https://github.com/kontext-security/kontext/commit/f9d7919d82fcaeedcf2efbfdfbb533ec115b0d29))
* **modelusage:** keep a Claude cache write split below its total ([#655](https://github.com/kontext-security/kontext/issues/655)) ([2db0821](https://github.com/kontext-security/kontext/commit/2db0821aa2070f068f45f73e15912ce07297b84e))
* **shell:** classify PowerShell's web cmdlets (ENG-837) ([#644](https://github.com/kontext-security/kontext/issues/644)) ([378146e](https://github.com/kontext-security/kontext/commit/378146e5993c8b53edf6749e95ceb8a522f39012))
* **shellprojection:** read a program's directory as POSIX text on every host ([#637](https://github.com/kontext-security/kontext/issues/637)) ([0ab014c](https://github.com/kontext-security/kontext/commit/0ab014ced72ff541e183df70f698bb189fbc883d))

## [1.16.1](https://github.com/kontext-security/kontext/compare/v1.16.0...v1.16.1) (2026-10-28)


### Bug Fixes

* **modelusage:** account for each attempt of a Claude fallback request ([#646](https://github.com/kontext-security/kontext/issues/646)) ([d47d687](https://github.com/kontext-security/kontext/commit/d47d687612b6b02d6810daf18f352b78caae3928))
* **step-safety:** benchmark an in-scope sample so inferences run ([#647](https://github.com/kontext-security/kontext/issues/647)) ([2298a59](https://github.com/kontext-security/kontext/commit/2298a59d962ef827f1c79d6463fe9bc607929735))

## [1.16.0](https://github.com/kontext-security/kontext/compare/v1.15.0...v1.16.0) (2026-10-28)


### Features

* **guard:** evaluate PowerShell tool calls as shell commands ([#615](https://github.com/kontext-security/kontext/issues/615)) ([c44e625](https://github.com/kontext-security/kontext/commit/c44e62533555f9237e21b74c60bb61ab3b036d55))


### Bug Fixes

* **doctor:** don't promise a restart when launchd has unloaded the agent ([#639](https://github.com/kontext-security/kontext/issues/639)) ([bac224b](https://github.com/kontext-security/kontext/commit/bac224bbc07e7715e8d160d535760016d83c1e12))
* **homebrew:** stop the Gatekeeper prompt when launchd starts the cask binary ([#643](https://github.com/kontext-security/kontext/issues/643)) ([de99851](https://github.com/kontext-security/kontext/commit/de99851cd9b01ef296fffc0966ff1affdeefc5c1))
* **installation,profile,cedarpolicy,endpointconfig:** windows-safe directory sync and private-file check ([#607](https://github.com/kontext-security/kontext/issues/607)) ([9fd4d49](https://github.com/kontext-security/kontext/commit/9fd4d49474f965e78d32368398f97b57daf0ac4c))
* **runtimehost:** per-user session dir ([#609](https://github.com/kontext-security/kontext/issues/609)) ([67c7a02](https://github.com/kontext-security/kontext/commit/67c7a02344e5099e996701a88f424553cf1f6edc))

## [1.15.0](https://github.com/kontext-security/kontext/compare/v1.14.1...v1.15.0) (2026-10-27)


### Features

* **agent:** record and enforce Cursor tool calls; report agent versions ([#632](https://github.com/kontext-security/kontext/issues/632)) ([613c42a](https://github.com/kontext-security/kontext/commit/613c42a167787dab41859cc52210bf69b2322610))
* **catalog:** classify community Databricks MCP tools (ENG-794) ([#628](https://github.com/kontext-security/kontext/issues/628)) ([bd1d65e](https://github.com/kontext-security/kontext/commit/bd1d65e6e38ed72d0b697093958a9f9a8c05577c))
* **policy:** classify Databricks data export destinations (ENG-793) ([#627](https://github.com/kontext-security/kontext/issues/627)) ([94d3dac](https://github.com/kontext-security/kontext/commit/94d3dac446fb6ac1d0c15033029a28aa655e9fd1))


### Bug Fixes

* **cowork:** find Claude Desktop 3.x agent sessions under &lt;org&gt;/agent ([#621](https://github.com/kontext-security/kontext/issues/621)) ([fee8f90](https://github.com/kontext-security/kontext/commit/fee8f904d011056322c9eaab16fecbf1d8a6a7c4))
* **github:** classify organization and account administration (ENG-789) ([#625](https://github.com/kontext-security/kontext/issues/625)) ([4a38602](https://github.com/kontext-security/kontext/commit/4a38602fa125073f45d16f441975b7d3ba64c934))
* **policy:** classify MCP workflow mutations (ENG-790) ([#626](https://github.com/kontext-security/kontext/issues/626)) ([bda7450](https://github.com/kontext-security/kontext/commit/bda7450b026c459e467ada2605ae3775b8e1a379))
* **shell:** classify wget, HTTPie and provider scripts (ENG-791) ([#624](https://github.com/kontext-security/kontext/issues/624)) ([b0c3dd7](https://github.com/kontext-security/kontext/commit/b0c3dd70fc62d91dd20230dcd1b118eef377fbfc))
* **turns:** no turns for subagent hand-backs, shell echoes and Codex's own threads ([#623](https://github.com/kontext-security/kontext/issues/623)) ([1e8976c](https://github.com/kontext-security/kontext/commit/1e8976c9ce50a2a0d615c02978e31a65395661fb))

## [1.14.1](https://github.com/kontext-security/kontext/compare/v1.14.0...v1.14.1) (2026-10-26)


### Bug Fixes

* **hooks:** add Homebrew Claude user hooks and diagnose configuration conflicts ([#617](https://github.com/kontext-security/kontext/issues/617)) ([fb2cb9d](https://github.com/kontext-security/kontext/commit/fb2cb9dad79691ada426479de53cd7d873ceb245))

## [1.14.0](https://github.com/kontext-security/kontext/compare/v1.13.1...v1.14.0) (2026-10-26)


### Features

* **turns:** mint a turn per prompt, stamp actions and usage, upload turn records ([#600](https://github.com/kontext-security/kontext/issues/600)) ([bee2577](https://github.com/kontext-security/kontext/commit/bee2577e4879100a8ad1b5406eccdae6f915fa73))
* **turns:** one excerpt bound for Summaries and Full payloads ([#604](https://github.com/kontext-security/kontext/issues/604)) ([ffc07a6](https://github.com/kontext-security/kontext/commit/ffc07a6bc066d5c961590fc161a09a0137773ded))


### Bug Fixes

* **databricks:** SQL Kontext cannot read is delete and admin (ENG-792) ([#613](https://github.com/kontext-security/kontext/issues/613)) ([b72db31](https://github.com/kontext-security/kontext/commit/b72db315df927a6901bc3e178524a6887c99c260))
* **mcpconfig:** name a connector from the authority scan when its session record is missing (ENG-795) ([#614](https://github.com/kontext-security/kontext/issues/614)) ([a857ac3](https://github.com/kontext-security/kontext/commit/a857ac38fa4faa4023635312befbdbcaecff69bf))
* **redaction:** mask URL credentials for every scheme before upload ([#605](https://github.com/kontext-security/kontext/issues/605)) ([95d4da9](https://github.com/kontext-security/kontext/commit/95d4da94a7ae3c7d63aa332a74e1314228ceafe2))

## [1.13.1](https://github.com/kontext-security/kontext/compare/v1.13.0...v1.13.1) (2026-10-20)


### Bug Fixes

* **mcpconfig:** never touch macOS privacy-guarded folders from the daemon ([#601](https://github.com/kontext-security/kontext/issues/601)) ([35254fa](https://github.com/kontext-security/kontext/commit/35254fa69fa571ca80b3a19d266c9798ae27d664))

## [1.13.0](https://github.com/kontext-security/kontext/compare/v1.12.1...v1.13.0) (2026-10-20)


### Features

* **authority:** name claude.ai connectors from Claude desktop session files ([#590](https://github.com/kontext-security/kontext/issues/590)) ([3df9cb3](https://github.com/kontext-security/kontext/commit/3df9cb31d4dec1734cfbaf38d7f28f3d38014b44))
* **shellprojection:** classify the databricks CLI, databricks api and curl to Databricks hosts (ENG-737) ([#589](https://github.com/kontext-security/kontext/issues/589)) ([dd99f3c](https://github.com/kontext-security/kontext/commit/dd99f3c320ae112b81309a42edf6eba939cbda1d))
* **toolcatalog:** classify Databricks SQL by the tier it raises (ENG-734) ([#585](https://github.com/kontext-security/kontext/issues/585)) ([c74cf21](https://github.com/kontext-security/kontext/commit/c74cf21527ea1b1772408353f348719f72f304f7))
* **toolcatalog:** classify the Databricks sandbox and web search tools (ENG-735) ([#592](https://github.com/kontext-security/kontext/issues/592)) ([da68a75](https://github.com/kontext-security/kontext/commit/da68a755f7a58c1ce4e40fd12b065c8186f40385))
* **toolcatalog:** Databricks MCP catalog with server kinds and SQL-aware tiers (ENG-735) ([#591](https://github.com/kontext-security/kontext/issues/591)) ([9d78b7b](https://github.com/kontext-security/kontext/commit/9d78b7bde11186551ae33354df303b7b2b55fe33))
* **toolcatalog:** generated Databricks route table from databricks/cli and the Go SDK (ENG-736) ([#586](https://github.com/kontext-security/kontext/issues/586)) ([8c4928e](https://github.com/kontext-security/kontext/commit/8c4928e11da2dc08cc56c5f53b88f0c86d11b6bc))
* **toolcatalog:** refresh Databricks weekly: live managed MCP tools/list and route table regen (ENG-738) ([#598](https://github.com/kontext-security/kontext/issues/598)) ([f9c79e3](https://github.com/kontext-security/kontext/commit/f9c79e3b1701b763f8f2c5ea7b5257fec75353f5))
* **toolcatalog:** resolve MCP servers by URL from agent configs (ENG-733) ([#588](https://github.com/kontext-security/kontext/issues/588)) ([58dcfc7](https://github.com/kontext-security/kontext/commit/58dcfc7edb482ba2228adf9cad6a4051d78b77a1))


### Bug Fixes

* **guard:** resolve claude.ai connectors in the CLI and record the Cedar provider (ENG-758) ([#595](https://github.com/kontext-security/kontext/issues/595)) ([93f7186](https://github.com/kontext-security/kontext/commit/93f71864e62c828cf80e76f95ee58c6b6db6768b))
* **mcpconfig:** read only a Desktop record's first 4 KiB for its cliSessionId; stabilize timing tests (ENG-759) ([#599](https://github.com/kontext-security/kontext/issues/599)) ([4c7be70](https://github.com/kontext-security/kontext/commit/4c7be70496552f9e6796040d29dcde66d3f72b0b))
* **mcpconfig:** read only the cliSessionId of other sessions' Desktop records on a connector lookup (ENG-759) ([#597](https://github.com/kontext-security/kontext/issues/597)) ([3ffffee](https://github.com/kontext-security/kontext/commit/3ffffeecad372601810090d41f237ca7e0a8fc1b))
* **shellprojection:** keep Databricks facts on oversized commands, read computed curl headers and bodies as opaque (ENG-758) ([#596](https://github.com/kontext-security/kontext/issues/596)) ([97ef9d3](https://github.com/kontext-security/kontext/commit/97ef9d30fb4a5ebb9d96c04a4c53464492009e19))

## [1.12.1](https://github.com/kontext-security/kontext/compare/v1.12.0...v1.12.1) (2026-10-19)


### Bug Fixes

* **hooks:** encode observe results without a permission decision (ENG-743) ([#583](https://github.com/kontext-security/kontext/issues/583)) ([22afd23](https://github.com/kontext-security/kontext/commit/22afd23b067184f6e9814d4fa2841cf66623e95c))

## [1.12.0](https://github.com/kontext-security/kontext/compare/v1.11.0...v1.12.0) (2026-10-15)


### Features

* **homebrew:** publish a cask next to the tap formula ([#570](https://github.com/kontext-security/kontext/issues/570)) ([adb4592](https://github.com/kontext-security/kontext/commit/adb45928b62118e22904b4dad31e75958bc2aad9))
* **ledger:** prune ledger rows the hosted ledger has accepted ([#558](https://github.com/kontext-security/kontext/issues/558)) ([f682c93](https://github.com/kontext-security/kontext/commit/f682c93e68961a1425883630fb96bea8b406718e))
* **release:** sign and notarize macOS binaries with Developer ID ([#569](https://github.com/kontext-security/kontext/issues/569)) ([1d71930](https://github.com/kontext-security/kontext/commit/1d71930e29f0d5d6c24e1c7f4873b38f33587ed4))


### Bug Fixes

* **cost:** import Codex sub-agent usage under the session its hooks report ([#567](https://github.com/kontext-security/kontext/issues/567)) ([bbe8f40](https://github.com/kontext-security/kontext/commit/bbe8f40389558235cbffbccdcd8eecc96480729d))
* **cost:** parse only appended transcript lines on each stream flush ([#564](https://github.com/kontext-security/kontext/issues/564)) ([93ebc5f](https://github.com/kontext-security/kontext/commit/93ebc5f7995b703e91496e7629ecd8e953f64aff))
* **cost:** skip unchanged tool usage records on each stream flush ([#566](https://github.com/kontext-security/kontext/issues/566)) ([3822ff8](https://github.com/kontext-security/kontext/commit/3822ff8cab62b92145c69dcd5233d66aca9d661e))
* **cost:** stop rewriting every transcript source on each stream flush ([#557](https://github.com/kontext-security/kontext/issues/557)) ([1099adb](https://github.com/kontext-security/kontext/commit/1099adb1814b3a306e09b11547859c16deed3408))
* **guard:** bump x/text to v0.43.0 so step-safety NFC matches HF ([#562](https://github.com/kontext-security/kontext/issues/562)) ([b3c768f](https://github.com/kontext-security/kontext/commit/b3c768fe1a51d3ed78aa9dfc8cb67874761123a1))
* **guard:** match HF's Unicode 9.0 NFC around newer combining marks ([#563](https://github.com/kontext-security/kontext/issues/563)) ([ccf1ed4](https://github.com/kontext-security/kontext/commit/ccf1ed4b612b0d9baf86dd96c234ec6baa7be34e))
* **guard:** replace goSentencePiece with an HF-exact Unigram encoder ([#559](https://github.com/kontext-security/kontext/issues/559)) ([88f175b](https://github.com/kontext-security/kontext/commit/88f175b36fc582f8c3aba03f0cf85542bdf62ecb))
* **homebrew:** drop conflicts_with so the formula installs from an untrusted tap ([#574](https://github.com/kontext-security/kontext/issues/574)) ([8e3b03a](https://github.com/kontext-security/kontext/commit/8e3b03af053fa51d22030134016a88c350166eb0))
* **homebrew:** drop the llama.cpp dependency from the tap formula ([#568](https://github.com/kontext-security/kontext/issues/568)) ([3868fe8](https://github.com/kontext-security/kontext/commit/3868fe84c50f037fe8cd5341558d6fd8441d48fd))
* **policy:** allow tool calls when the policy is not ready or the principal is unresolved ([#560](https://github.com/kontext-security/kontext/issues/560)) ([efa8622](https://github.com/kontext-security/kontext/commit/efa86223321fac926970e939ad55c92b854dbb85))

## [1.11.0](https://github.com/kontext-security/kontext/compare/v1.10.0...v1.11.0) (2026-10-13)


### Features

* **ledger:** record the tool tier in the decision fact's cedar_request ([#549](https://github.com/kontext-security/kontext/issues/549)) ([bbc04d3](https://github.com/kontext-security/kontext/commit/bbc04d3b2530c9a83cf1459a7af88425aa67a348))
* **merlin:** add V3 precision model and Claude prompt repair ([#551](https://github.com/kontext-security/kontext/issues/551)) ([1951ac3](https://github.com/kontext-security/kontext/commit/1951ac38c93c661470432f72c23c367b80c49aef))
* **merlin:** enable new matched-replay model by default ([#541](https://github.com/kontext-security/kontext/issues/541)) ([05b187f](https://github.com/kontext-security/kontext/commit/05b187f390862b6e242dde285fabf3404b9ebac9))
* **policy:** tier Jira, HubSpot and GitHub MCP tools and classify their shell routes ([#542](https://github.com/kontext-security/kontext/issues/542)) ([0e800eb](https://github.com/kontext-security/kontext/commit/0e800eba001291e36127fc5b692b56435039c19e))
* **toolcatalog:** tier every GitHub MCP tool like the provider catalogs ([#544](https://github.com/kontext-security/kontext/issues/544)) ([bb5b861](https://github.com/kontext-security/kontext/commit/bb5b8610b35f3437d8efe8ce9aa1b89c5e85d77d))


### Bug Fixes

* **cloud:** health-check HTTP/2 connections to the Kontext cloud ([#552](https://github.com/kontext-security/kontext/issues/552)) ([b9315aa](https://github.com/kontext-security/kontext/commit/b9315aa761a887dec65b748bfc0a1b8d2040d873))
* **doctor:** name stale Claude hooks and the command that repairs them ([#537](https://github.com/kontext-security/kontext/issues/537)) ([f3b23de](https://github.com/kontext-security/kontext/commit/f3b23de57debde1a5dcdff21117ae4dc0cba589e))
* **hooks:** fail open when the policy daemon cannot decide ([#556](https://github.com/kontext-security/kontext/issues/556)) ([d578821](https://github.com/kontext-security/kontext/commit/d578821116d13d9ad67878e05c32abbde240aaae))
* **ledgerfact:** omit cedar_request over the hosted shell projection bound ([#543](https://github.com/kontext-security/kontext/issues/543)) ([49deae8](https://github.com/kontext-security/kontext/commit/49deae8507a8c1197f1867f6badf8990ae8524b0))
* **shellprojection:** classify gh write commands with --help as reads ([#553](https://github.com/kontext-security/kontext/issues/553)) ([9a7f54b](https://github.com/kontext-security/kontext/commit/9a7f54b0877db5defaf5817cfd7761d4b150196e))
* **toolcatalog:** keep the tier of a GitHub call whose input drifted ([#550](https://github.com/kontext-security/kontext/issues/550)) ([62076fd](https://github.com/kontext-security/kontext/commit/62076fd01e9d96b9dcc92d7e65925fc5632878f0))

## [1.10.0](https://github.com/kontext-security/kontext/compare/v1.9.1...v1.10.0) (2026-10-01)


### Features

* **managedobserve:** prepare kontext for homebrew-core builds ([#534](https://github.com/kontext-security/kontext/issues/534)) ([f4da574](https://github.com/kontext-security/kontext/commit/f4da57427945c55a1cb314968c740c264decda74))
* **merlin:** embed opt-in precision candidate ([#533](https://github.com/kontext-security/kontext/issues/533)) ([8a0096c](https://github.com/kontext-security/kontext/commit/8a0096c658167f29b1ee4927e812ff316e9d84c8))
* **packaging:** add homebrew-core formula, CI build and lag alarm ([#536](https://github.com/kontext-security/kontext/issues/536)) ([d9d7e29](https://github.com/kontext-security/kontext/commit/d9d7e297a9c53c7d9eb2df941805c8c46dfc98a0))

## [1.9.1](https://github.com/kontext-security/kontext/compare/v1.9.0...v1.9.1) (2026-09-23)


### Bug Fixes

* **hooks:** migrate self-serve Claude hooks after upgrades ([#530](https://github.com/kontext-security/kontext/issues/530)) ([77294bb](https://github.com/kontext-security/kontext/commit/77294bbb2fae595b2b3bdaeab9da860edc0103d0))

## [1.9.0](https://github.com/kontext-security/kontext/compare/v1.8.1...v1.9.0) (2026-09-22)


### Features

* **authority:** read no-prompt settings for Cursor, Windsurf, Gemini CLI, Cline, OpenCode ([#525](https://github.com/kontext-security/kontext/issues/525)) ([a8be693](https://github.com/kontext-security/kontext/commit/a8be693df96901580eaaba642666a3308f06ed15))
* **authority:** read the remaining catalog agents ([#527](https://github.com/kontext-security/kontext/issues/527)) ([7bcbea4](https://github.com/kontext-security/kontext/commit/7bcbea4124d8b415d4c8402f5b2bb85c289f6b1e))
* **cost:** capture tool-related model usage ([#517](https://github.com/kontext-security/kontext/issues/517)) ([0527e24](https://github.com/kontext-security/kontext/commit/0527e246fa63cf915d9855b3f9e6532923102ca3))


### Bug Fixes

* **hooks:** validate equivalent commands and installed Codex layers ([#528](https://github.com/kontext-security/kontext/issues/528)) ([969ba5f](https://github.com/kontext-security/kontext/commit/969ba5ffb860483c31ba168f512a33945de8b819))
* **inventory:** decide where Cowork runs from the latest session on the Mac ([#529](https://github.com/kontext-security/kontext/issues/529)) ([d8b74d8](https://github.com/kontext-security/kontext/commit/d8b74d896d24dfe41691f5eeea49166ec795e516))
* **telemetry:** report the running CLI version independently ([#514](https://github.com/kontext-security/kontext/issues/514)) ([885e31f](https://github.com/kontext-security/kontext/commit/885e31f6ad0597873901c137a352bb9fedcfeef6))

## [1.8.1](https://github.com/kontext-security/kontext/compare/v1.8.0...v1.8.1) (2026-09-19)


### Bug Fixes

* **hooks:** validate Codex installation layers independently ([#523](https://github.com/kontext-security/kontext/issues/523)) ([82c7b7a](https://github.com/kontext-security/kontext/commit/82c7b7a260d06afcf172620f2cd38e450cd22a50))

## [1.8.0](https://github.com/kontext-security/kontext/compare/v1.7.0...v1.8.0) (2026-09-19)


### Features

* **hooks:** share hook installation across scopes ([#521](https://github.com/kontext-security/kontext/issues/521)) ([68113c4](https://github.com/kontext-security/kontext/commit/68113c408225f572c674b93e4eb893ea9ccbd8ea))

## [1.7.0](https://github.com/kontext-security/kontext/compare/v1.6.1...v1.7.0) (2026-09-19)


### Features

* **setup:** report the connected person, add whoami, refuse a reused setup command ([#506](https://github.com/kontext-security/kontext/issues/506)) ([45a0bcf](https://github.com/kontext-security/kontext/commit/45a0bcf1d5ff02844295b933c00de89c52e279b9))

## [1.6.1](https://github.com/kontext-security/kontext/compare/v1.6.0...v1.6.1) (2026-09-18)


### Features

* **discovery:** derive Cowork sandbox status from hook sessions ([#516](https://github.com/kontext-security/kontext/issues/516)) ([796bd17](https://github.com/kontext-security/kontext/commit/796bd176f4551c45a0d3ed19f743c04a3a5beeb4))


### Bug Fixes

* **doctor:** organization installs do not require system Codex hooks ([#519](https://github.com/kontext-security/kontext/issues/519)) ([85ce3d0](https://github.com/kontext-security/kontext/commit/85ce3d003db91d069e1ffe69a1f852f8d57a4d31))

## [1.6.0](https://github.com/kontext-security/kontext/compare/v1.5.1...v1.6.0) (2026-09-18)


### Features

* **authority:** report daemon scans and hook disk access ([#505](https://github.com/kontext-security/kontext/issues/505)) ([b7b702f](https://github.com/kontext-security/kontext/commit/b7b702ffef88f239c630e68828c293847f5c0b63))
* **authority:** scan agent configuration and ambient credential presence ([#504](https://github.com/kontext-security/kontext/issues/504)) ([26d8998](https://github.com/kontext-security/kontext/commit/26d8998114cecb4fd1784d5fa19ae61a87ec02df))
* **guard:** run scoped step-safety inference with ONNX ([#478](https://github.com/kontext-security/kontext/issues/478)) ([ba9d52c](https://github.com/kontext-security/kontext/commit/ba9d52c955f573bc4ac2b6637fef390bcfdd7fa5))
* **guard:** stream Merlin predictions with review context ([#500](https://github.com/kontext-security/kontext/issues/500)) ([2bd746b](https://github.com/kontext-security/kontext/commit/2bd746ba59135063264def5be1d25c9d8e101e91))


### Bug Fixes

* **authority:** keep agent facts after a file read timeout ([#508](https://github.com/kontext-security/kontext/issues/508)) ([9544858](https://github.com/kontext-security/kontext/commit/95448585101f0951c257efb2fd12ac9ed45ab85d))
* **authority:** preserve facts on real developer Macs ([#507](https://github.com/kontext-security/kontext/issues/507)) ([cfcf641](https://github.com/kontext-security/kontext/commit/cfcf6417dea5e6dee6497ce68d5f60568e0cb6b4))
* **authority:** preserve hook access and resume reporting after switches ([#510](https://github.com/kontext-security/kontext/issues/510)) ([e7ded0f](https://github.com/kontext-security/kontext/commit/e7ded0fd06f21474d7752642780666e85ef30873))
* **authority:** restrict reads and reuse unchanged configuration ([#509](https://github.com/kontext-security/kontext/issues/509)) ([90253a3](https://github.com/kontext-security/kontext/commit/90253a366239aa292e70a7c4d496beeea64f6650))
* **authority:** send the local opt-out marker only to servers that know the scan flag ([#512](https://github.com/kontext-security/kontext/issues/512)) ([793cbd6](https://github.com/kontext-security/kontext/commit/793cbd6c3afac53c94e3e2ba04a628677b4efc29))
* **cowork:** evaluate Cedar policies for Cowork hooks ([#511](https://github.com/kontext-security/kontext/issues/511)) ([5c67a1e](https://github.com/kontext-security/kontext/commit/5c67a1e434596514c24c2316d81a410d35d617ef))
* **cowork:** recognize shortened session directories ([#513](https://github.com/kontext-security/kontext/issues/513)) ([982afbe](https://github.com/kontext-security/kontext/commit/982afbe6f6669f24ce8916e4aeeeaeb371066398))
* **doctor:** detect system-managed Codex hooks ([#503](https://github.com/kontext-security/kontext/issues/503)) ([05e0423](https://github.com/kontext-security/kontext/commit/05e04230b880102fe3751d613c5755f144322e49))
* **policy:** allow tool calls when evaluation errors ([#515](https://github.com/kontext-security/kontext/issues/515)) ([23e66d2](https://github.com/kontext-security/kontext/commit/23e66d2285538dac4b54ce1a3147b67f7a6da0c9))

## [1.5.1](https://github.com/kontext-security/kontext/compare/v1.5.0...v1.5.1) (2026-09-10)


### Bug Fixes

* **guard:** preserve provider hook metadata in ledger receipts ([#495](https://github.com/kontext-security/kontext/issues/495)) ([08b26cc](https://github.com/kontext-security/kontext/commit/08b26cc41f75e8a9e9ab07b03feee078501bf542))

## [1.5.0](https://github.com/kontext-security/kontext/compare/v1.4.0...v1.5.0) (2026-09-10)


### Features

* **discovery:** report installed endpoint agents ([#496](https://github.com/kontext-security/kontext/issues/496)) ([05b4d64](https://github.com/kontext-security/kontext/commit/05b4d6405abf9de49f391ab5cf1787424c3d604b))


### Bug Fixes

* **doctor:** judge organization-managed installs by what the launcher sees ([#492](https://github.com/kontext-security/kontext/issues/492)) ([45cfb4b](https://github.com/kontext-security/kontext/commit/45cfb4b180ee8ba134e3b696c22c9fa4b7fd5555))
* **guard:** record a withdrawn deployment as a disabled fact instead of dropping the decision ([#494](https://github.com/kontext-security/kontext/issues/494)) ([e0ac7a3](https://github.com/kontext-security/kontext/commit/e0ac7a3b75a81a3e5b77964823981c2ef083dca8))

## [1.4.0](https://github.com/kontext-security/kontext/compare/v1.3.0...v1.4.0) (2026-09-05)


### Features

* **ledger:** carry the evaluated Cedar request in decision facts ([#487](https://github.com/kontext-security/kontext/issues/487)) ([6f08b96](https://github.com/kontext-security/kontext/commit/6f08b96f9c5a42f424b8514848f70e6ad46d9871))
* **toolcatalog:** Known names the GitHub tool ids a Mac can report ([#489](https://github.com/kontext-security/kontext/issues/489)) ([c82a75b](https://github.com/kontext-security/kontext/commit/c82a75b2d3e6231be4d5a48c9ca65d024c99a1cf))

## [1.3.0](https://github.com/kontext-security/kontext/compare/v1.2.0...v1.3.0) (2026-09-02)


### Features

* **managed-observe:** report a stable device key for endpoint reconciliation ([#463](https://github.com/kontext-security/kontext/issues/463)) ([0419f86](https://github.com/kontext-security/kontext/commit/0419f86c22eed4c667c290c01c718b1ffb9522ce))
* **riskclassifier:** add observe-only risk types ([#472](https://github.com/kontext-security/kontext/issues/472)) ([59ec3b4](https://github.com/kontext-security/kontext/commit/59ec3b474e83a170805176b9d8c58313f5db69f8))
* **setup:** never overwrite an existing workspace on a plain re-run ([#474](https://github.com/kontext-security/kontext/issues/474)) ([8043996](https://github.com/kontext-security/kontext/commit/8043996f5c4d392f39426ba6687c186d1e0d4f9d))


### Bug Fixes

* **ci:** bump Go to 1.25.13 so govulncheck passes again ([#464](https://github.com/kontext-security/kontext/issues/464)) ([abba156](https://github.com/kontext-security/kontext/commit/abba1566fd792cc430805e5dd6596225379c977c))

## [1.2.0](https://github.com/kontext-security/kontext-cli/compare/v1.1.1...v1.2.0) (2026-08-11)


### Features

* **managed-observe:** report Claude Code hook health with every heartbeat ([#460](https://github.com/kontext-security/kontext-cli/issues/460)) ([eba60aa](https://github.com/kontext-security/kontext-cli/commit/eba60aaa8e772310e5f5dd4a398f6f741ebf8229))

## [1.1.1](https://github.com/kontext-security/kontext-cli/compare/v1.1.0...v1.1.1) (2026-08-10)


### Bug Fixes

* **setup:** let `kontext setup` re-run against the active profile ([#458](https://github.com/kontext-security/kontext-cli/issues/458)) ([9608939](https://github.com/kontext-security/kontext-cli/commit/96089399f4654770963866f2475e2613b1842972))

## [1.1.0](https://github.com/kontext-security/kontext-cli/compare/v1.0.1...v1.1.0) (2026-08-10)


### Features

* **profile:** switch workspaces and backends without reinstalling ([#446](https://github.com/kontext-security/kontext-cli/issues/446)) ([1f2fe59](https://github.com/kontext-security/kontext-cli/commit/1f2fe5961daa360a7065c1f1c67364882399a845))


### Bug Fixes

* **endpointconfig:** tolerate weak ETags and log refresh failures ([#454](https://github.com/kontext-security/kontext-cli/issues/454)) ([48e859a](https://github.com/kontext-security/kontext-cli/commit/48e859a4a3feea3aeae3659d9fe21f4ba5990445))

## [1.0.1](https://github.com/kontext-security/kontext-cli/compare/v1.0.0...v1.0.1) (2026-08-05)


### Bug Fixes

* **daemon:** answer decision hooks before annotation and persistence ([#450](https://github.com/kontext-security/kontext-cli/issues/450)) ([6ba6c39](https://github.com/kontext-security/kontext-cli/commit/6ba6c397b28d21cda84ecfd8828d3e0f5ee18621))

## [1.0.0](https://github.com/kontext-security/kontext-cli/compare/v0.16.0...v1.0.0) (2026-08-04)


### ⚠ BREAKING CHANGES

* retire legacy managed sessions ([#440](https://github.com/kontext-security/kontext-cli/issues/440))

### Features

* compute the risk annotation in the decision path and upload it ([#428](https://github.com/kontext-security/kontext-cli/issues/428)) ([2eb0fc9](https://github.com/kontext-security/kontext-cli/commit/2eb0fc94a12251a9b37cf705bd0369593c7c46ad))
* **config:** negotiate endpoint-config v2 and honour the guardrail switch ([#433](https://github.com/kontext-security/kontext-cli/issues/433)) ([d1cbf28](https://github.com/kontext-security/kontext-cli/commit/d1cbf2801160bf7a6539aa5a052a8b03dbc54623))
* **doctor:** identify builds by source revision, not version string ([#435](https://github.com/kontext-security/kontext-cli/issues/435)) ([d106002](https://github.com/kontext-security/kontext-cli/commit/d10600212346ee76f59e3a0b3cb9a9254b874a4d))
* **doctor:** report core setup health ([#441](https://github.com/kontext-security/kontext-cli/issues/441)) ([e4711d8](https://github.com/kontext-security/kontext-cli/commit/e4711d8f29721b8c161a1cf0dc989a8a0504ead5))
* **guard:** run the guardrail LLM in the managed daemon too ([#436](https://github.com/kontext-security/kontext-cli/issues/436)) ([fa23eb6](https://github.com/kontext-security/kontext-cli/commit/fa23eb6c3af79a8f7b846f183e7401e59fd0102d))
* observe-mode bash risk classifier (SVM + local guardrail LLM) ([#414](https://github.com/kontext-security/kontext-cli/issues/414)) ([f1a1904](https://github.com/kontext-security/kontext-cli/commit/f1a1904bb5c65c12351e398673126b196ca14991))
* retire legacy managed sessions ([#440](https://github.com/kontext-security/kontext-cli/issues/440)) ([f5be064](https://github.com/kontext-security/kontext-cli/commit/f5be0642b9fdb1dc4dbf0b953b300a9b07ed6d18))
* **setup:** make the local risk model an optional setup step ([#444](https://github.com/kontext-security/kontext-cli/issues/444)) ([938bd18](https://github.com/kontext-security/kontext-cli/commit/938bd18a5d0d6f754b9017e687817b27945b9a49))
* single guardrail LLM (stock Qwen3-0.6B, V2 prompt) replacing the JSON judge ([#423](https://github.com/kontext-security/kontext-cli/issues/423)) ([f7be605](https://github.com/kontext-security/kontext-cli/commit/f7be605b164746b38ddc5b9d20dd44a94e9ae50b))


### Bug Fixes

* **managed:** survive a mode the running build does not implement ([#434](https://github.com/kontext-security/kontext-cli/issues/434)) ([3f4e33a](https://github.com/kontext-security/kontext-cli/commit/3f4e33a2464efe771cda34432e58fff571eff080))

## [0.16.0](https://github.com/kontext-security/kontext-cli/compare/v0.15.1...v0.16.0) (2026-07-29)


### Features

* add staging brew channel for testing branches against the staging backend ([#395](https://github.com/kontext-security/kontext-cli/issues/395)) ([d2400bc](https://github.com/kontext-security/kontext-cli/commit/d2400bc143e335fc854acfbabbe840a64655817b))
* **config:** sync endpoint configuration independently ([#387](https://github.com/kontext-security/kontext-cli/issues/387)) ([69d72f5](https://github.com/kontext-security/kontext-cli/commit/69d72f5d70598d40c76a89085dc98bf6b1ac2ab7))
* **ledger:** add Decision Fact v1 contract mirror and golden corpus ([#416](https://github.com/kontext-security/kontext-cli/issues/416)) ([9b96cb0](https://github.com/kontext-security/kontext-cli/commit/9b96cb06b1270e9f99ff6c4910346271700c4a21))
* **ledger:** build the decision fact from evaluation outcomes ([#417](https://github.com/kontext-security/kontext-cli/issues/417)) ([7b7847b](https://github.com/kontext-security/kontext-cli/commit/7b7847bbc4a53e0fd9efeadfa71ede9d3c4c06ac))
* **policy:** add Go Cedar decision conformance ([#383](https://github.com/kontext-security/kontext-cli/issues/383)) ([eab6639](https://github.com/kontext-security/kontext-cli/commit/eab66390bdec55e6a7c7a130307584cd09d3315f))
* **policy:** add Go Cedar evaluator conformance ([#382](https://github.com/kontext-security/kontext-cli/issues/382)) ([3184f5d](https://github.com/kontext-security/kontext-cli/commit/3184f5dbebc5ef2b814cc4d6287268016524262a))
* **policy:** cache native Cedar deployments ([#384](https://github.com/kontext-security/kontext-cli/issues/384)) ([e6d02c2](https://github.com/kontext-security/kontext-cli/commit/e6d02c29eb9aaa191068fc6db6ab2ffdb9714a99))
* **policy:** gate Cedar enforcement cutover ([#386](https://github.com/kontext-security/kontext-cli/issues/386)) ([0ea3fd0](https://github.com/kontext-security/kontext-cli/commit/0ea3fd0f922f1d6e1a3a29f6fb4e3de0ec577a05))
* **policy:** observe local Cedar decisions ([#385](https://github.com/kontext-security/kontext-cli/issues/385)) ([02d90ec](https://github.com/kontext-security/kontext-cli/commit/02d90ec7c5a2155ac94b304f6ffcfeba8035e0ae))
* **policy:** resolve enforcement from remote rollout mode ([#412](https://github.com/kontext-security/kontext-cli/issues/412)) ([063cf95](https://github.com/kontext-security/kontext-cli/commit/063cf95eb4a0074b78b45c7fee5a8c93640d7b32))
* **setup:** default self-serve installs to remote mode ([#413](https://github.com/kontext-security/kontext-cli/issues/413)) ([7fc4166](https://github.com/kontext-security/kontext-cli/commit/7fc4166e2051a8fc2c396d044aab5c67a961a685))


### Bug Fixes

* **guard:** keep local policy evaluation advisory ([#421](https://github.com/kontext-security/kontext-cli/issues/421)) ([a85d4b1](https://github.com/kontext-security/kontext-cli/commit/a85d4b1c0d10ad90ea6ca8e6947e4d7809459c07))
* **guard:** redact command summaries with the shared payloadcapture ruleset ([#377](https://github.com/kontext-security/kontext-cli/issues/377)) ([bdec9e5](https://github.com/kontext-security/kontext-cli/commit/bdec9e5b267bd995e677d58b5b3df16a43454c17))
* **ledger:** bind decision facts into signed receipts ([#418](https://github.com/kontext-security/kontext-cli/issues/418)) ([c1b3939](https://github.com/kontext-security/kontext-cli/commit/c1b39399a45261b93dfbdfdb8554733f5992d066))
* **payloadcapture:** sync rules/2 review fixes from kontext[#655](https://github.com/kontext-security/kontext-cli/issues/655) ([#429](https://github.com/kontext-security/kontext-cli/issues/429)) ([3f80846](https://github.com/kontext-security/kontext-cli/commit/3f80846b65a8b8423ef959682f885b551bef8f1b))

## [0.15.1](https://github.com/kontext-security/kontext-cli/compare/v0.15.0...v0.15.1) (2026-07-21)


### Bug Fixes

* **deps:** bump vite to 7.3.5 and esbuild to 0.28.1 for open security alerts ([#380](https://github.com/kontext-security/kontext-cli/issues/380)) ([7ae08ff](https://github.com/kontext-security/kontext-cli/commit/7ae08ff9799135f3a819f6da8f86841434d4aa4f))
* managed-observe stale-daemon recovery — binary watchdog, status breadcrumb, doctor + --fix (ENG-516) ([#373](https://github.com/kontext-security/kontext-cli/issues/373)) ([eb92ea2](https://github.com/kontext-security/kontext-cli/commit/eb92ea2f4f44893bd1b4b5a4b6383490c174e020))
* **managedobserve:** log consecutive stream flush failures unconditionally ([#394](https://github.com/kontext-security/kontext-cli/issues/394)) ([068e945](https://github.com/kontext-security/kontext-cli/commit/068e9450619253b03803327cc64324629fafef86))
* **managedstream:** drain past wide receipt ranges, restore batch limit after reductions ([#393](https://github.com/kontext-security/kontext-cli/issues/393)) ([7b77d80](https://github.com/kontext-security/kontext-cli/commit/7b77d8047ecf7b75fc07dfed903816886c6938f9))
* **sqlite:** chunk ledger IN() queries and guard wide receipt rowid ranges ([#392](https://github.com/kontext-security/kontext-cli/issues/392)) ([45a0f16](https://github.com/kontext-security/kontext-cli/commit/45a0f16b8de9ab7cd94cce93a73d003f7145c949))

## [0.15.0](https://github.com/kontext-security/kontext-cli/compare/v0.14.1...v0.15.0) (2026-07-09)


### Features

* add payload capture library ([#365](https://github.com/kontext-security/kontext-cli/issues/365)) ([a4a4d59](https://github.com/kontext-security/kontext-cli/commit/a4a4d59ec60b49f11a868aab653900a6d9db0c0e))
* apply org payload capture mode from the policy snapshot ([#367](https://github.com/kontext-security/kontext-cli/issues/367)) ([c2e5034](https://github.com/kontext-security/kontext-cli/commit/c2e5034176034aea472e8463dbab68e05de7c7ac))
* hubspot provider policy — classifier, sync, dry-run + Cowork bash coverage ([#364](https://github.com/kontext-security/kontext-cli/issues/364)) ([625db1e](https://github.com/kontext-security/kontext-cli/commit/625db1e082b7917346145ccb367f9630ec31f5bd))
* record captured tool payloads in the local ledger ([#366](https://github.com/kontext-security/kontext-cli/issues/366)) ([37e3fb1](https://github.com/kontext-security/kontext-cli/commit/37e3fb1bf2c4bad1a85b170e0cfa163d1385928a))


### Bug Fixes

* **build:** bump Go to 1.25.12 for GO-2026-5856 ([#370](https://github.com/kontext-security/kontext-cli/issues/370)) ([addf27d](https://github.com/kontext-security/kontext-cli/commit/addf27db5f6f284c93a4db4c01f49f936ffc8964))

## [0.14.1](https://github.com/kontext-security/kontext-cli/compare/v0.14.0...v0.14.1) (2026-07-08)


### Bug Fixes

* **managedstream:** raise flush client timeout to 30s, env-tunable (ENG-514) ([#368](https://github.com/kontext-security/kontext-cli/issues/368)) ([e38621f](https://github.com/kontext-security/kontext-cli/commit/e38621fbb551e6261f6fd61f428f3e4896ba2845))

## [0.14.0](https://github.com/kontext-security/kontext-cli/compare/v0.13.0...v0.14.0) (2026-07-07)


### Features

* **githubpolicy:** snapshot v3 — group layer and endpoint directory identity ([#347](https://github.com/kontext-security/kontext-cli/issues/347)) ([6e7bda3](https://github.com/kontext-security/kontext-cli/commit/6e7bda3aadacf65973b5a994a931cc503d4dbf5d))
* **managed:** report device user_email in hosted batches ([#346](https://github.com/kontext-security/kontext-cli/issues/346)) ([ff45775](https://github.com/kontext-security/kontext-cli/commit/ff45775e95e3bd67942fc44f79863bf37c8c37dd))


### Bug Fixes

* **daemon:** ack non-blocking hooks before the ledger write ([#362](https://github.com/kontext-security/kontext-cli/issues/362)) ([dad4e4d](https://github.com/kontext-security/kontext-cli/commit/dad4e4defce3014f1cc6b58ce6bcc55fabb9fdc0))
* **managedstream:** drain the full export backlog in one flush ([#360](https://github.com/kontext-security/kontext-cli/issues/360)) ([f0e25a5](https://github.com/kontext-security/kontext-cli/commit/f0e25a515b0e6fa278e958b6f43916218519a153))
* **managedstream:** hold the persisted export cursor back by a safety lag ([#361](https://github.com/kontext-security/kontext-cli/issues/361)) ([ebb2cf1](https://github.com/kontext-security/kontext-cli/commit/ebb2cf142ad66abb9dd0eec06c6c344465942946))

## [0.13.0](https://github.com/kontext-security/kontext-cli/compare/v0.12.1...v0.13.0) (2026-06-29)


### Features

* add codex agent adapter ([#319](https://github.com/kontext-security/kontext-cli/issues/319)) ([49cc356](https://github.com/kontext-security/kontext-cli/commit/49cc3569f64a2b2d036b876f3138765516cc58b0))
* emit claude agent identities ([#342](https://github.com/kontext-security/kontext-cli/issues/342)) ([41d6d1b](https://github.com/kontext-security/kontext-cli/commit/41d6d1b4b94a7bf3ef78e0ee24ab98e7ca837fb9))
* install codex self-serve hooks ([#320](https://github.com/kontext-security/kontext-cli/issues/320)) ([512faea](https://github.com/kontext-security/kontext-cli/commit/512faeaa46f9b0300a7eabefa9380e75ba8d18d7))

## [0.12.1](https://github.com/kontext-security/kontext-cli/compare/v0.12.0...v0.12.1) (2026-06-24)


### Bug Fixes

* **setup:** clean org-managed setup UX ([d0b054f](https://github.com/kontext-security/kontext-cli/commit/d0b054f821a6207a76354424bff3c2b734530334))

## [0.12.0](https://github.com/kontext-security/kontext-cli/compare/v0.11.0...v0.12.0) (2026-06-24)


### Features

* use managed hooks for self-serve cowork ([#338](https://github.com/kontext-security/kontext-cli/issues/338)) ([4daf31d](https://github.com/kontext-security/kontext-cli/commit/4daf31d48475f9f3bfa91f6fb230df5dffd4216a))

## [0.11.0](https://github.com/kontext-security/kontext-cli/compare/v0.10.3...v0.11.0) (2026-06-22)


### Features

* **githubpolicy:** bump snapshot schema to v2 (ENG-450 review) ([#315](https://github.com/kontext-security/kontext-cli/issues/315)) ([b70f474](https://github.com/kontext-security/kontext-cli/commit/b70f47492d9e094d5909b00d23ca90cabcf4d357))
* **managedconfig:** remove client organization id ([#304](https://github.com/kontext-security/kontext-cli/issues/304)) ([ec24f75](https://github.com/kontext-security/kontext-cli/commit/ec24f75f7cc4f7c1f90a5fef6d1d354a80f949da))
* **managedobserve:** add daemon homebrew updater ([#317](https://github.com/kontext-security/kontext-cli/issues/317)) ([a52136b](https://github.com/kontext-security/kontext-cli/commit/a52136b88f291dbe3408a3377e95b7efa31edb3a))


### Bug Fixes

* **githubpolicy:** most-specific-wins eval + endpoint subject (ENG-450) ([#307](https://github.com/kontext-security/kontext-cli/issues/307)) ([bb2cb11](https://github.com/kontext-security/kontext-cli/commit/bb2cb116b275aa22996750182c2d4467f444f017))
* **setup:** avoid launchagent double restart ([#314](https://github.com/kontext-security/kontext-cli/issues/314)) ([f7c9c1d](https://github.com/kontext-security/kontext-cli/commit/f7c9c1d95077a72d67d00a4f7ef45049ec2adadc))

## [0.10.3](https://github.com/kontext-security/kontext-cli/compare/v0.10.2...v0.10.3) (2026-06-18)


### Bug Fixes

* **setup:** tolerate loaded agent after kickstart timeout ([#311](https://github.com/kontext-security/kontext-cli/issues/311)) ([195bb2a](https://github.com/kontext-security/kontext-cli/commit/195bb2a552aa1273d0696fe3dc6d92be4c87ca52))

## [0.10.2](https://github.com/kontext-security/kontext-cli/compare/v0.10.1...v0.10.2) (2026-06-18)


### Bug Fixes

* **setup:** bound launch agent install safely ([#309](https://github.com/kontext-security/kontext-cli/issues/309)) ([d5d34b2](https://github.com/kontext-security/kontext-cli/commit/d5d34b26cfc691c7f5e0081c2666743eb2bd942f))

## [0.10.1](https://github.com/kontext-security/kontext-cli/compare/v0.10.0...v0.10.1) (2026-06-18)


### Bug Fixes

* **setup:** reload owned launchagent on reinstall ([#305](https://github.com/kontext-security/kontext-cli/issues/305)) ([a5cbf68](https://github.com/kontext-security/kontext-cli/commit/a5cbf6831f1d6bba711add7091a855d383b3b17f))

## [0.10.0](https://github.com/kontext-security/kontext-cli/compare/v0.9.0...v0.10.0) (2026-06-18)


### Features

* **managedstream:** add daemon heartbeats ([#301](https://github.com/kontext-security/kontext-cli/issues/301)) ([0d0ce2e](https://github.com/kontext-security/kontext-cli/commit/0d0ce2eb5c5a201fe476dfe4628e2d8a75e6d367))


### Bug Fixes

* **managedobserve:** refresh install token per flush ENG-446 ([ad6a795](https://github.com/kontext-security/kontext-cli/commit/ad6a79554aebac4e873bb2814d1a55e491ce4855))
* **setup:** clarify daemon wait state ([72164b8](https://github.com/kontext-security/kontext-cli/commit/72164b87aea22cb9bd1ef17c456de5f27620cfda))

## [0.9.0](https://github.com/kontext-security/kontext-cli/compare/v0.8.1...v0.9.0) (2026-06-18)


### Features

* **cowork:** observe Claude Cowork tool calls via per-session settings injection ([#283](https://github.com/kontext-security/kontext-cli/issues/283)) ([0751807](https://github.com/kontext-security/kontext-cli/commit/0751807868fff89c07d5b5ca0f75971bb7c5a280))
* **githubpolicy:** evaluate synced GitHub policy locally in observer mode (ENG-426) ([#279](https://github.com/kontext-security/kontext-cli/issues/279)) ([ab2010f](https://github.com/kontext-security/kontext-cli/commit/ab2010f53cf5f37dfd33a706608e79152af1e09b))
* **managedobserve:** add daemon lifecycle ([#193](https://github.com/kontext-security/kontext-cli/issues/193)) ([a8dfd0e](https://github.com/kontext-security/kontext-cli/commit/a8dfd0ebba4d04dfc2fe98d13e85838a09ce913b))
* **managed:** report deployed package version to ledger ([#232](https://github.com/kontext-security/kontext-cli/issues/232)) ([6a8c3b1](https://github.com/kontext-security/kontext-cli/commit/6a8c3b174d3f675c2216514fb1044676bf710921))
* **managed:** stream ledger batches to hosted backend ([#196](https://github.com/kontext-security/kontext-cli/issues/196)) ([2696a62](https://github.com/kontext-security/kontext-cli/commit/2696a62b30d11a779f904ef15dced1c09a26c84c))
* **observe:** surface revoked install tokens; doctor managed-observe section ([#278](https://github.com/kontext-security/kontext-cli/issues/278)) ([7c9b80a](https://github.com/kontext-security/kontext-cli/commit/7c9b80a34fc8ffe0571a22d83d9353104d091fc4))
* **selfserve:** scope-aware config/identity paths, user settings merge, version fallback ([#276](https://github.com/kontext-security/kontext-cli/issues/276)) ([5476754](https://github.com/kontext-security/kontext-cli/commit/547675444d906d031a2238b7a6c3eb4f8f5f01be))
* **setup:** kontext setup / --uninstall for self-serve managed observe ([#277](https://github.com/kontext-security/kontext-cli/issues/277)) ([7963e30](https://github.com/kontext-security/kontext-cli/commit/7963e302fa214a3189014abe4eb7d330af251915))


### Bug Fixes

* **clawpatch:** address daily finding ([#199](https://github.com/kontext-security/kontext-cli/issues/199)) ([fe9631c](https://github.com/kontext-security/kontext-cli/commit/fe9631c53fbfbaf71c4e12d647d3b940d3623a73))
* **clawpatch:** address daily finding ([#215](https://github.com/kontext-security/kontext-cli/issues/215)) ([a407b1d](https://github.com/kontext-security/kontext-cli/commit/a407b1d47fa536b79fc490ebca65193f69093ce6))
* **cli:** emit canonical access control events ([#223](https://github.com/kontext-security/kontext-cli/issues/223)) ([261f238](https://github.com/kontext-security/kontext-cli/commit/261f238eee169e5ac68404baf4dc43a628b3ae71))
* **hook:** decode array tool_response from MCP tools ([#246](https://github.com/kontext-security/kontext-cli/issues/246)) ([53974e7](https://github.com/kontext-security/kontext-cli/commit/53974e7808c4a28e52a03b3bcfb0987795065acb))
* **managed:** gate managed loopback HTTP config ([#233](https://github.com/kontext-security/kontext-cli/issues/233)) ([fb3fb85](https://github.com/kontext-security/kontext-cli/commit/fb3fb85198ac56e050fd34ea601449640511fbda))
* **managedobserve:** avoid startup db lock ([#195](https://github.com/kontext-security/kontext-cli/issues/195)) ([aa5cffa](https://github.com/kontext-security/kontext-cli/commit/aa5cffaec5b65d0e1a630f7e4c030bb47ddaa8dc))
* **managedstream:** split hosted ingest batches ([#260](https://github.com/kontext-security/kontext-cli/issues/260)) ([a78e44a](https://github.com/kontext-security/kontext-cli/commit/a78e44aa7b7140bf27d16b5b48880d4e47c63101))
* **managedstream:** use fixed ledger timestamp cursors ([#267](https://github.com/kontext-security/kontext-cli/issues/267)) ([2378437](https://github.com/kontext-security/kontext-cli/commit/237843747ea98179fdd0f404a1d4551ff1be005e))
* optimize guard risk provider classification ([#221](https://github.com/kontext-security/kontext-cli/issues/221)) ([3350778](https://github.com/kontext-security/kontext-cli/commit/33507786704c0d9aba49923cd3e6bbd25f4485e9))
* optimize internal/guard/risk signal deduping ([#198](https://github.com/kontext-security/kontext-cli/issues/198)) ([0ba34ea](https://github.com/kontext-security/kontext-cli/commit/0ba34ea63f6a4975d445cf7944b0d78c97b10300))
* optimize managed settings validation scan ([#214](https://github.com/kontext-security/kontext-cli/issues/214)) ([ddff856](https://github.com/kontext-security/kontext-cli/commit/ddff8567876c84d01b7d408085eb7e070f7e393e))
* **selfserve:** harden managed observe cli readiness ([#286](https://github.com/kontext-security/kontext-cli/issues/286)) ([3befe3e](https://github.com/kontext-security/kontext-cli/commit/3befe3eb6565507a28c336b70dfa2378ed27e893))

## [0.8.1](https://github.com/kontext-security/kontext-cli/compare/v0.8.0...v0.8.1) (2026-05-20)


### Bug Fixes

* reflect guard mode in dashboard ([#190](https://github.com/kontext-security/kontext-cli/issues/190)) ([7540b9d](https://github.com/kontext-security/kontext-cli/commit/7540b9d30ee25e3dba9443c1e240d009f14199cc))

## [0.8.0](https://github.com/kontext-security/kontext-cli/compare/v0.7.0...v0.8.0) (2026-05-20)


### Features

* **claude:** add managed settings contract ([#179](https://github.com/kontext-security/kontext-cli/issues/179)) ([0d4f469](https://github.com/kontext-security/kontext-cli/commit/0d4f4690bfb2b1c5f67295fda412a878d92e2607))
* **claude:** expose managed settings CLI ([#180](https://github.com/kontext-security/kontext-cli/issues/180)) ([82539d6](https://github.com/kontext-security/kontext-cli/commit/82539d660efb5fb89b1d82c6f2a13283d36acd53))
* **claudemanaged:** mark lifecycle hooks async ([#189](https://github.com/kontext-security/kontext-cli/issues/189)) ([de5d20c](https://github.com/kontext-security/kontext-cli/commit/de5d20c47e79a99dfd394f051d831ea578fe7f8b))
* **guard-dashboard:** split decision log from observed activity ([#186](https://github.com/kontext-security/kontext-cli/issues/186)) ([1ef9bf1](https://github.com/kontext-security/kontext-cli/commit/1ef9bf141a391b527d5f5702d350e7efb42c6fdd))
* **guard:** add authorization ledger ([#178](https://github.com/kontext-security/kontext-cli/issues/178)) ([02e4300](https://github.com/kontext-security/kontext-cli/commit/02e43008e794b42a278359097960a10ca4ce6564))
* **guard:** improve local judge startup progress ([#188](https://github.com/kontext-security/kontext-cli/issues/188)) ([66b9a43](https://github.com/kontext-security/kontext-cli/commit/66b9a435a91bee77256a0952bf31933795d1b8dd))
* **managed:** add installation identity store ([#176](https://github.com/kontext-security/kontext-cli/issues/176)) ([958c2c1](https://github.com/kontext-security/kontext-cli/commit/958c2c1883434595324508dbe40984eca41d9cdc))
* **managed:** add managed config contract ([#175](https://github.com/kontext-security/kontext-cli/issues/175)) ([213b6a6](https://github.com/kontext-security/kontext-cli/commit/213b6a67b1ea7f6eea118b670e832de6e3f0002a))


### Bug Fixes

* **ENG-332:** remove macOS guard notifications ([#163](https://github.com/kontext-security/kontext-cli/issues/163)) ([487daaa](https://github.com/kontext-security/kontext-cli/commit/487daaa91f557d5a69d31e487ee536adc398bfde))
* optimize internal/credential template entry ordering ([#182](https://github.com/kontext-security/kontext-cli/issues/182)) ([5244bdd](https://github.com/kontext-security/kontext-cli/commit/5244bddb605d0a5fa4f04f7aae5e6f08043b6b88))

## [0.7.0](https://github.com/kontext-security/kontext-cli/compare/v0.6.0...v0.7.0) (2026-05-18)


### Features

* add local guard judge contract ([#132](https://github.com/kontext-security/kontext-cli/issues/132)) ([ef6a3cd](https://github.com/kontext-security/kontext-cli/commit/ef6a3cd1c1cfba54e3c4e8c645c27b3c7829a5c3))
* **cli:** make kontext start local-first ([#140](https://github.com/kontext-security/kontext-cli/issues/140)) ([02a34bf](https://github.com/kontext-security/kontext-cli/commit/02a34bfaf553a7d7dd5adf2fa4fba09168bd7667))
* **dashboard:** show guard diagnostics ([#156](https://github.com/kontext-security/kontext-cli/issues/156)) ([dcbdf4a](https://github.com/kontext-security/kontext-cli/commit/dcbdf4a3925a21c7605a65001617cb75d57f6182))
* **guard:** add deterministic policy engine ([#131](https://github.com/kontext-security/kontext-cli/issues/131)) ([3a0f16e](https://github.com/kontext-security/kontext-cli/commit/3a0f16e94cb205b317a0f8d8d42e2ba66096f452))
* **guard:** add policy config store ([#135](https://github.com/kontext-security/kontext-cli/issues/135)) ([520c3b6](https://github.com/kontext-security/kontext-cli/commit/520c3b679421d36ef79fe2430441e7dc10abe057))
* **guard:** add policy profile dashboard ([#137](https://github.com/kontext-security/kontext-cli/issues/137)) ([0b0e856](https://github.com/kontext-security/kontext-cli/commit/0b0e856c8f63bbf3ee321bf319d789968e1488de))
* **guard:** connect deterministic policy and judge ([#154](https://github.com/kontext-security/kontext-cli/issues/154)) ([25f0d32](https://github.com/kontext-security/kontext-cli/commit/25f0d32707b2de240d5907d4ca542166c0b074b5))
* manage local judge runtime ([#136](https://github.com/kontext-security/kontext-cli/issues/136)) ([09f4fc0](https://github.com/kontext-security/kontext-cli/commit/09f4fc070146b0ad1924f82b6ac23b26ade079bd))
* **runtime service:** Guard now starts a Unix-socket localruntime.Service alongside the existing HTTP daemon ([#122](https://github.com/kontext-security/kontext-cli/issues/122)) ([3e87e12](https://github.com/kontext-security/kontext-cli/commit/3e87e12ae91dd9a2546b816b6b1b38b2cc4a8289))
* **runtime service:** Introduce runtime service and make existing Unix socket more generic ([#121](https://github.com/kontext-security/kontext-cli/issues/121)) ([2bbaa93](https://github.com/kontext-security/kontext-cli/commit/2bbaa933273dd8f7bd39af03849f5c638db1c974))


### Bug Fixes

* **dashboard:** contain command drawer text ([#157](https://github.com/kontext-security/kontext-cli/issues/157)) ([4107e31](https://github.com/kontext-security/kontext-cli/commit/4107e319b180f85fb936f8b8d6d66a0bf79fb435))
* **dashboard:** polish activity summary and log groups ([#153](https://github.com/kontext-security/kontext-cli/issues/153)) ([fc79101](https://github.com/kontext-security/kontext-cli/commit/fc7910160ed271e816acf3439eef0d8be48a16e9))
* harden npm dependency resolution ([#114](https://github.com/kontext-security/kontext-cli/issues/114)) ([86eadf5](https://github.com/kontext-security/kontext-cli/commit/86eadf512d35ddb329f53fb9d24a61e561a260db))
* optimize judge fixture category matching ([#146](https://github.com/kontext-security/kontext-cli/issues/146)) ([0bad7ab](https://github.com/kontext-security/kontext-cli/commit/0bad7ab17c71be2c2ec8b35b39da79a37b0a2410))
* **repo:** remove repo-wide codeowners ([#133](https://github.com/kontext-security/kontext-cli/issues/133)) ([73557f0](https://github.com/kontext-security/kontext-cli/commit/73557f0dd0b47f1b6da0a69f36eb8168fa981455))

## [0.6.0](https://github.com/kontext-security/kontext-cli/compare/v0.5.1...v0.6.0) (2026-05-03)


### Features

* add hosted hook sidecar transport ([#94](https://github.com/kontext-security/kontext-cli/issues/94)) ([22873e7](https://github.com/kontext-security/kontext-cli/commit/22873e79e648b36a7327903cb9415fac82a063f4))
* share claude hook runtime ([#93](https://github.com/kontext-security/kontext-cli/issues/93)) ([500bc71](https://github.com/kontext-security/kontext-cli/commit/500bc71e4e779883e511177091eb2583ed269312))

## [0.5.1](https://github.com/kontext-security/kontext-cli/compare/v0.5.0...v0.5.1) (2026-05-01)


### Bug Fixes

* add exponential backoff to sidecar heartbeat loop ([#88](https://github.com/kontext-security/kontext-cli/issues/88)) ([b166c9d](https://github.com/kontext-security/kontext-cli/commit/b166c9d4251c493f8408de6657f96d14321252dd))

## [0.5.0](https://github.com/kontext-security/kontext-cli/compare/v0.4.0...v0.5.0) (2026-05-01)


### Features

* add local Guard mode ([#82](https://github.com/kontext-security/kontext-cli/issues/82)) ([d957510](https://github.com/kontext-security/kontext-cli/commit/d957510dda4361f9a333a7697e11154b9f0c9fcf))
* **cli:** forward Claude hook metadata ([#81](https://github.com/kontext-security/kontext-cli/issues/81)) ([fb254b3](https://github.com/kontext-security/kontext-cli/commit/fb254b3500b3e77d0b27bb93ab53dfb23741e580))
* **run:** require successful BootstrapCli before launching runtime ([#78](https://github.com/kontext-security/kontext-cli/issues/78)) ([a0ce263](https://github.com/kontext-security/kontext-cli/commit/a0ce263129faed71e4e1920e230ad9e015d73900))


### Bug Fixes

* auto-refresh OIDC token with proactive + reactive strategy ([#17](https://github.com/kontext-security/kontext-cli/issues/17)) ([c5492d3](https://github.com/kontext-security/kontext-cli/commit/c5492d36a14acc5b412a41f0a9815c706255218b))

## [0.4.0](https://github.com/kontext-security/kontext-cli/compare/v0.3.0...v0.4.0) (2026-04-18)


### Features

* **cli:** add verbose diagnostics mode ([#68](https://github.com/kontext-security/kontext-cli/issues/68)) ([8de7536](https://github.com/kontext-security/kontext-cli/commit/8de75362722d35a2853e468036f2cf4ae34adf83))
* **cli:** prompt to upgrade when a new version is available ([#73](https://github.com/kontext-security/kontext-cli/issues/73)) ([85c791e](https://github.com/kontext-security/kontext-cli/commit/85c791e422d23db929eacaec5cbacf3cc2bb568b))
* **hooks:** quiet default allow reasons ([#71](https://github.com/kontext-security/kontext-cli/issues/71)) ([43d07a2](https://github.com/kontext-security/kontext-cli/commit/43d07a263ba1f05ba53d90bb9591fbc70968c503))


### Bug Fixes

* **auth:** reject gateway reauth account mismatch ([#69](https://github.com/kontext-security/kontext-cli/issues/69)) ([c000223](https://github.com/kontext-security/kontext-cli/commit/c000223230b300f89d2dcac0d19b5bfa0a8c3885))
* **auth:** use stable session identity ([#66](https://github.com/kontext-security/kontext-cli/issues/66)) ([60ba8f3](https://github.com/kontext-security/kontext-cli/commit/60ba8f351a3e37c1ed7b8aac8a030fda214b8198))
* **ci:** run release please with app token ([#74](https://github.com/kontext-security/kontext-cli/issues/74)) ([bba527b](https://github.com/kontext-security/kontext-cli/commit/bba527bc2ad2934e0b5fbf9a7188afc274d98f30))
* **cli:** harden hook and credential error handling ([#64](https://github.com/kontext-security/kontext-cli/issues/64)) ([bf33df7](https://github.com/kontext-security/kontext-cli/commit/bf33df74d204f89f4ff04a389755f26610344592))
* **start:** preflight agent launch setup ([#67](https://github.com/kontext-security/kontext-cli/issues/67)) ([c40cbeb](https://github.com/kontext-security/kontext-cli/commit/c40cbebaa6b522f1a0c27544249419df49356a63))
* **start:** summarize missing provider setup ([#70](https://github.com/kontext-security/kontext-cli/issues/70)) ([faab6fc](https://github.com/kontext-security/kontext-cli/commit/faab6fc0dcf956e184cd29a9eeceeb251688b375))

## [0.3.0](https://github.com/kontext-security/kontext-cli/compare/v0.2.2...v0.3.0) (2026-04-14)


### Features

* sync managed CLI env placeholders ([#61](https://github.com/kontext-security/kontext-cli/issues/61)) ([ccd60be](https://github.com/kontext-security/kontext-cli/commit/ccd60bef83b225c48088385b89b75d84b9a06a30))

## [0.2.2](https://github.com/kontext-security/kontext-cli/compare/v0.2.1...v0.2.2) (2026-04-14)


### Bug Fixes

* cut over github org and release links ([#58](https://github.com/kontext-security/kontext-cli/issues/58)) ([fa561fd](https://github.com/kontext-security/kontext-cli/commit/fa561fd4b09a09e0ce930e0a3f6f4f976e829ecb))

## [0.2.1](https://github.com/kontext-security/kontext-cli/compare/v0.2.0...v0.2.1) (2026-04-10)


### Bug Fixes

* handle provider required in hosted connect ([#52](https://github.com/kontext-security/kontext-cli/issues/52)) ([93bae50](https://github.com/kontext-security/kontext-cli/commit/93bae50afcefa1ccd56f76685eaeea4bee303d07))

## [0.2.0](https://github.com/kontext-security/kontext-cli/compare/v0.1.1...v0.2.0) (2026-04-09)


### Features

* **cli:** add logout command ([#46](https://github.com/kontext-security/kontext-cli/issues/46)) ([840c98c](https://github.com/kontext-security/kontext-cli/commit/840c98cec7eb85c8812b43664f02f3264e2cc340))
* **cli:** check for new releases on startup ([#48](https://github.com/kontext-security/kontext-cli/issues/48)) ([ef435d6](https://github.com/kontext-security/kontext-cli/commit/ef435d6e6cd0f74b9c0fe0291c9b66bb64c11440))


### Bug Fixes

* **cli:** exchange gateway token after agent auth ([#50](https://github.com/kontext-security/kontext-cli/issues/50)) ([77608e2](https://github.com/kontext-security/kontext-cli/commit/77608e2fbdcfad5448e3bc19f61c1bb53f1066ff))
* **cli:** scope exchanges to the session agent ([#47](https://github.com/kontext-security/kontext-cli/issues/47)) ([3c236bc](https://github.com/kontext-security/kontext-cli/commit/3c236bc239ad6e321d0bc8ed399bc0eb3174e0b5))
* **cli:** use agent-scoped gateway login for connect sessions ([#49](https://github.com/kontext-security/kontext-cli/issues/49)) ([0ab023c](https://github.com/kontext-security/kontext-cli/commit/0ab023cc5d336a3c03966ce6f8679f83ea80bc2a))
* use connect-session URL for provider auth ([8aeede0](https://github.com/kontext-security/kontext-cli/commit/8aeede08b0714c3af4ec55ed542816916b45630e))

## [0.1.1](https://github.com/kontext-security/kontext-cli/compare/v0.1.0...v0.1.1) (2026-04-09)


### Bug Fixes

* handle provider_reauthorization_required as reconnect-needed ([#27](https://github.com/kontext-security/kontext-cli/issues/27)) ([8e89e26](https://github.com/kontext-security/kontext-cli/commit/8e89e2674ac88f5fe2f8f5907034bd851a15ff97))
* harden CLI repo for public release ([075d44f](https://github.com/kontext-security/kontext-cli/commit/075d44ffd014a911ef6a8e63a19d7868cfbc407b))

## 0.1.0 (2026-04-09)


### Features

* implement kontext login — OIDC PKCE with system keyring ([c692eb5](https://github.com/kontext-security/kontext-cli/commit/c692eb5c6de63534a128ea977d72b3d46692ae8f))
* implement kontext start — unified first-run experience ([067d199](https://github.com/kontext-security/kontext-cli/commit/067d199b6c507b5ab20541c75fec808246219189))
* initial CLI package — kontext start with Claude Code hooks ([6f3e99f](https://github.com/kontext-security/kontext-cli/commit/6f3e99fe32a286f500404b7b7d6c21542c282096))
* interactive template creation on first run ([3e55beb](https://github.com/kontext-security/kontext-cli/commit/3e55beb5047a466c2e26ca7c4bb3ca09f1447cb8))
* rewrite CLI in Go with protobuf service definitions ([a6e6c3d](https://github.com/kontext-security/kontext-cli/commit/a6e6c3d109c9e046abeb10611a46168bcd3200d0))
* wire full governance telemetry pipeline ([#3](https://github.com/kontext-security/kontext-cli/issues/3)) ([bd16ef2](https://github.com/kontext-security/kontext-cli/commit/bd16ef281e8fc6dda1e45154e63a27fa56fbc526))
* wire up credential exchange via RFC 8693 + OIDC token refresh ([#7](https://github.com/kontext-security/kontext-cli/issues/7)) ([0eb1840](https://github.com/kontext-security/kontext-cli/commit/0eb184021a8416d8e270113576d333d7571d4b38))


### Bug Fixes

* **ci:** pass github_token to buf-setup-action ([#5](https://github.com/kontext-security/kontext-cli/issues/5)) ([13e1f89](https://github.com/kontext-security/kontext-cli/commit/13e1f89e64baa80a90951eb367ebda56dca2de1c))
* default API URL to api.kontext.security ([4907c76](https://github.com/kontext-security/kontext-cli/commit/4907c76143fd120058af760628dc20ab99991889))
* gitignore .env.kontext (user-specific) ([590f451](https://github.com/kontext-security/kontext-cli/commit/590f451a640f05e7964e00e282e2a6f02ffc8d13))
* launch agent without template instead of blocking ([5293c6b](https://github.com/kontext-security/kontext-cli/commit/5293c6b20acfb25db897aee3d1ce6487f24347b1))
* pass full parent env to agent subprocess ([318fb77](https://github.com/kontext-security/kontext-cli/commit/318fb77c2dfdc5cef9ee99b11295c5d9c78d3015))
* propagate IngestEvent errors and document HTTP/2 requirement ([#15](https://github.com/kontext-security/kontext-cli/issues/15)) ([5e7e2e2](https://github.com/kontext-security/kontext-cli/commit/5e7e2e2eb757dfd990e9b9487559e6ba39f4612a))
* remove Setpgid — let agent control the terminal ([b2b4478](https://github.com/kontext-security/kontext-cli/commit/b2b447856f3a294ceae98b4d65ec66678124651e))
* replace interactive init with dashboard pointer ([ab3b1e3](https://github.com/kontext-security/kontext-cli/commit/ab3b1e30e8516e323feb006009f66f0afabf6fec))
* skip failed credential exchanges instead of aborting ([747184d](https://github.com/kontext-security/kontext-cli/commit/747184dbcc9bb17545afceff3da3c35c67c9a263))
* use buf managed mode for go_package override ([#6](https://github.com/kontext-security/kontext-cli/issues/6)) ([dcc9d7a](https://github.com/kontext-security/kontext-cli/commit/dcc9d7a49117d4ee20d1a7ffe2ee50ca602f17f0))
* use OAuth authorization server metadata instead of OIDC discovery ([acd0cde](https://github.com/kontext-security/kontext-cli/commit/acd0cde591d9fe5f7e4a410dfd1e01e39643e0d9))
