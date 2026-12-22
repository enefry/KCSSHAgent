<img src="Design/KCSSH.png" width="96" alt="KCSSH">

# KCSSH

基于 [Secretive](https://github.com/maxgoedjen/secretive) 的 macOS 密钥管理器，提供 macOS 和 iOS 内置 SSH 终端。默认新建 iCloud 钥匙串同步的 ECDSA-384 软件密钥，可单独选择本机 Secure Enclave。同步密钥签名时，私钥会短暂进入 Agent 内存。

Mac 只需运行一个 KCSSH.app。关窗后，内置 SSH Agent 随应用在菜单栏常驻。从密钥管理窗口工具栏或菜单栏选择 **SSH**。[连接、同步与测试说明](docs/SSH-Terminal.md) 介绍服务器配置、主机指纹及每台设备的登录方式。

**批量备份或还原 iCloud 密钥** 可在 Mac 的密钥列表或本机设置中打开，iOS 在服务器列表点云锁图标。选中的密钥会导出为一个 AES-256-GCM 加密的 `.kcsshkeys` 文件，可保存到 iCloud Drive 或本地。导出和还原都要输入主密码。改密后请保留导出时的主密码，详见[操作说明](docs/KCSSHAgent-Verification.md#批量备份或还原-icloud-密钥)。

用 Xcode 打开 [Sources/KCSSH.xcodeproj](Sources/KCSSH.xcodeproj)，按用途选择 Scheme。

| Scheme | 运行平台 | 用途 |
| --- | --- | --- |
| `KCSSHMac` | macOS 15+ | 密钥管理、菜单栏 Agent 和 SSH 终端 |
| `KCSSHiOS` | iOS / iPadOS 18+ | iPhone 和 iPad 的 SSH 终端 |
| `PackageTests` | macOS | 运行共享 Swift 包测试（⌘U） |
| `SyncCheck` | macOS / iPhone | [独立的钥匙串同步验证](docs/KCSSH-SyncCheck.md)，仅限 Debug |

## 生成工程与构建

工程配置维护在 [Sources/project.yml](Sources/project.yml)。使用 Xcode 27.1 和 XcodeGen 2.46.0 验证。首次使用可通过 `brew install xcodegen` 安装生成器。在仓库根目录执行以下命令。

```bash
./Scripts/generate_project.sh      # 修改工程配置、增删源文件后重新生成
./Scripts/build.sh                # 依次归档 macOS 和 iOS 并导出
./Scripts/build.sh mac            # 仅构建 Mac 通用版
./Scripts/build.sh ios            # 仅构建 iOS 真机版
./Scripts/build.sh all --unsigned # 只做未签名归档
```

[构建脚本](Scripts/build.sh) 会先生成工程。直接修改生成的工程和共享 Scheme 会被覆盖。请通过 [本地配置](docs/KCSSHAgent-Verification.md#第一次运行) 设置自己的开发团队和 Bundle ID。默认使用 Apple Development 自动签名，需要本机已配置证书和描述文件。传入 `--archive-only` 可跳过导出。Xcode 27.1 在通用 Mac 构建时可能漏编 Swift 包的 Intel 切片，脚本用 `IDEEnableNewPackagePIFBuilder=NO` 处理。

| 平台 | Release 归档与导出文件，位于 `.noindex/artifacts/build/` |
| --- | --- |
| macOS | `mac/KCSSHMac.xcarchive`、`mac/KCSSH.zip`，打包前校验签名、钥匙串访问组和四个 XPC |
| iOS | `ios/KCSSHiOS.xcarchive`、`ios/export/KCSSHiOS.ipa`，开发版仅供描述文件覆盖的设备安装 |

再次构建会更新同一路径的产物。未签名归档保存在各平台的 `unsigned/` 子目录。日志位于 `.noindex/logs/`，构建缓存复用 `.noindex/DerivedData/`。脚本只在本地打包，不上传或公证。

### 构建号

`KCSSHMac` 和 `KCSSHiOS` 的 Build 前置动作运行 [编号脚本](Scripts/update_build_number.sh)。两个平台共用本地 `.noindex/BuildNumber.xcconfig`，按本机日期从 `YYYYMMDD01` 递增到 `YYYYMMDD99`。一次双端构建消耗两个编号，Mac App 和四个 XPC 共用同一编号。失败的构建也可能消耗编号。重新生成工程不会重置编号。直接使用 `-target`、运行 `PackageTests` 或 `SyncCheck` 不触发递增。GitHub Actions 归档沿用工作流提供的版本和构建号。

[查看单窗口设计与快捷键](Design/DESIGN.md) · [交互原型](Design/Workspace.html)

请先阅读 [开发与验证记录](docs/KCSSHAgent-Verification.md) 和 [设计规划](docs/KCSSHAgent-Plan.md)。开发签名版支持按应用计时授权、通知汇总、单把同步密钥的加密备份与离线验证。已在一台 Mac 的真实钥匙串上确认密钥可同步、授权仅限本机，并用临时密钥验证 Touch ID 登记、连续签名与取消。双机同步仍待验收。下方保留上游说明，其中的安装包、自动更新和硬件密钥保证仅适用于原项目及相应存储方式。

---

# Secretive [![Test](https://github.com/maxgoedjen/secretive/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/maxgoedjen/secretive/actions/workflows/test.yml) ![Release](https://github.com/maxgoedjen/secretive/workflows/Release/badge.svg)


Secretive is an app for protecting and managing SSH keys with the Secure Enclave.
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="/.github/readme/app-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="/.github/readme/app-light.png">
  <img src="/.github/readme/app-dark.png" alt="Screenshot of Secretive" width="600">
</picture>


## Why?

### Safer Storage

The most common setup for SSH keys is just keeping them on disk, guarded by proper permissions. This is fine in most cases, but it's not super hard for malicious users or malware to copy your private key. If you protect your keys with the Secure Enclave, it's impossible to export them, by design.

### Access Control

If your Mac has a Secure Enclave, it also has support for strong access controls like Touch ID, or authentication with Apple Watch. You can configure your keys so that they require Touch ID (or Watch) authentication before they're accessed.

<img src="/.github/readme/touchid.png" alt="Screenshot of Secretive authenticating with Touch ID" width="400">

### Notifications

Secretive also notifies you whenever your keys are accessed, so you're never caught off guard.

<img src="/.github/readme/notification.png" alt="Screenshot of Secretive notifying the user" width="600">

### Support for Smart Cards Too!

For Macs without Secure Enclaves, you can configure a Smart Card (such as a YubiKey) and use it for signing as well.

## Getting Started

### Installation

#### Direct Download

You can download the latest release over on the [Releases Page](https://github.com/maxgoedjen/secretive/releases)

#### Using Homebrew

    brew install secretive

### FAQ

There's a [FAQ here](FAQ.md).

### Auditable Build Process

Builds are produced by GitHub Actions with an auditable build and release generation process. Starting with Secretive 3.0, builds are attested using [GitHub Artifact Attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations). Attestations are viewable in the build log for a build, and also on the [main attestation page](https://github.com/maxgoedjen/secretive/attestations).

### A Note Around Code Signing and Keychains

While Secretive uses the Secure Enclave to protect keys, it still relies on Keychain APIs to store and access them. Keychain restricts reads of keys to the app (and specifically, the bundle ID) that created them. If you build Secretive from source, make sure you are consistent in which bundle ID you use so that the Keychain is able to locate your keys.

### Backups and Transfers to New Machines

Because secrets in the Secure Enclave are not exportable, they are not able to be backed up, and you will not be able to transfer them to a new machine. If you get a new Mac, just create a new set of secrets specific to that Mac.

## Security

Secretive's security policy is detailed in [SECURITY.md](SECURITY.md). To report security issues, please use [GitHub's private reporting feature.](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability#privately-reporting-a-security-vulnerability)

## Acknowledgements

### sekey
Secretive was inspired by the [sekey project](https://github.com/sekey/sekey).

### Localization
Secretive is localized to many languages by a generous team of volunteers. To learn more, see [LOCALIZING.md](LOCALIZING.md). Secretive's localization workflow is generously provided by [Crowdin](https://crowdin.com).
