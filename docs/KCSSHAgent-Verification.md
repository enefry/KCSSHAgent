# KCSSH 开发与验证

基线为 Secretive `4a54399`，最低系统 macOS 15。首轮已实现密钥库、Agent、管理界面和应用授权。开发签名版已在解锁的 Mac 上使用真实钥匙串的隔离条目完成免交互测试和 Touch ID 签名验收。双机同步和部分界面操作仍待验收，请使用新建的专用测试密钥。原始设计与完整验收清单见 [规划](KCSSHAgent-Plan.md)。

应用名为 **KCSSH**，内置签名服务为 **KCSSH Agent**。Xcode 工程和 Scheme 名沿用上游的 Secretive 和 SecretAgent。主程序和 Agent 使用相同的基础 Bundle ID。

钥匙串服务名取自当前构建的基础 Bundle ID。默认密钥库头为 `win.tools4me.kcsshagent.v1.header`，每把同步密钥各有一条 `win.tools4me.kcsshagent.v1.key` 记录，本机授权策略使用 `win.tools4me.kcsshagent.policy.v1`。在“钥匙串访问”的 iCloud 或本地项目中可以尝试搜索该前缀。切换到新前缀后，第一台 Mac 需重新建库并配置本机授权。快速解锁可按需重新登记。应用不会自动迁移或清除早期开发版的数据。

## 第一次运行

1. 用同一开发团队和同一组 Bundle ID 签名。主程序与登录项由 [Config.xcconfig](../Sources/Config/Config.xcconfig) 中的 `SECRETIVE_BASE_BUNDLE_ID` 分别追加 `.Host` 和 `.SecretAgent`。Debug 可直接在 Xcode 中为六个目标选择同一团队，目标中明确填写的团队优先于配置文件。使用变量配置时，可在被 Git 忽略的 `Sources/Config/OpenSource.xcconfig` 中设置 `SECRETIVE_DEVELOPMENT_TEAM_OSS` 和 `SECRETIVE_BASE_BUNDLE_ID_OSS`。[配置脚本](../configure_team_id.sh) 只写入开发团队，基础标识默认取工程配置。如果需要自定义基础标识，运行脚本后再设置覆盖值。改变标识可能使旧的访问组不可见。手动签名 Release 时，用 `KCSSH_HOST_RELEASE_PROFILE` 和 `KCSSH_AGENT_RELEASE_PROFILE` 分别指定自己的 Developer ID 描述文件。
2. 在系统设置中启用 iCloud 密码与钥匙串。打开 KCSSH 会直接进入「iCloud 钥匙串」。关闭窗口后，可从菜单栏的盾牌图标再次打开。登录时启动须在「本机设置 → 管理登录项」中另行确认。详见[单窗口操作说明](../Design/DESIGN.md)。
3. 进入「应用授权」，首次使用须本机认证后初始化。已配置的机器如果报错，应先重试读取并检查签名、钥匙串和策略文件。重建会清空已有规则，包括拒绝规则。
4. 第一台 Mac 创建密钥库，设置至少 12 个字符的独立长密码。新建密钥默认选中 ECDSA-384，另可选 Ed25519。名称、明文备注、指纹和公钥可在库锁定时预览。敏感内容请写在秘密备注中。建库时可以勾选本机快速解锁，默认关闭。也可稍后从「本机设置」开启或忘记本机凭据。
5. 第二台 Mac 等待记录到达，勿重复建库。通过独立可信途径核对指纹，打开「选择并启用密钥」，勾选要使用的密钥，输入一次主密码。启用后可复制公钥和查看 OpenSSH 公钥文件路径。若勾选记住本机，还须独立完成系统验证。取消登记仍可使用主密码。App 规则须在每台机器单独设置。
6. 在已启用的密钥详情中打开「连接与签名」，可按主机名生成 SSH 配置，或复制当前终端环境变量及 Git 仓库级签名命令。程序不会自动修改现有 SSH 或 Git 配置。首次签名默认逐次审批。经验证的来源和用途可从「最近活动」设置 1、5、15、30、60 分钟规则，或始终拒绝。计时从首次成功签名开始。菜单栏可单项撤销或立即锁定。
7. 在密钥详情选择「更多操作 → 创建加密备份」，使用独立密码保存单把软件密钥。可在「本机设置 → 加密备份 → 验证或恢复」中离线检查文件。提交恢复前必须核对指纹，恢复后需单独启用。

若遇到连续提示，先看侧栏「最近活动」中的签名、认证请求、授权复用、通知四项计数。已验证请求可通过「设置规则」按需限定时间和通知方式。仅逐次审批的请求会显示原因，例如未绑定会话、转发连接、来源签名无法核验。调用链中有无法核验的程序时，界面在可安全显示的情况下指出首个程序的文件名。该提示不包含目录或命令行参数。相同应用名称不足以共享授权。默认汇总通知不会自动延长授权。

## 实现边界

| 部分 | 当前行为 |
| --- | --- |
| [密钥库](../Sources/Packages/Sources/VaultKit/) | 每个库一个密码封装的库头，每把 SSH 密钥占一条可同步记录。删除标记独立保留。本机权限、索引和恢复信息不参与同步 |
| [本机启用索引](../Sources/Packages/Sources/VaultKit/PublicationIndex.swift) | 每个库的选择在本机钥匙串一次提交。批量启用前逐项复算指纹、试签并验签。只接受与启用记录和本机检查点完全一致的版本。看见删除标记就停用，核实标记及原记录后将 ID 记为已删除 |
| [字段编码](../Sources/Packages/Sources/VaultKit/SSHKeyRecord.swift) | 记录最多 4096 字节。按顺序编码 1 名称、2 明文备注、3 创建时间、4 修改时间、5 算法、6 SSH 公钥、7 SHA-256 指纹、8 私钥、9 秘密备注。名称最多 160 字节，两类备注分别最多 1024 个 UTF-8 字节。字段标志位 0 表示必需理解，位 1 表示加密。保留未知可选字段 |
| [密码与设备](../Sources/Packages/Sources/VaultKit/VaultFormat.swift) | 随机 256 位 K。Argon2id v1.3 使用 64 MiB、3 次迭代、4 条通道、16 字节盐、32 字节输出。[参考实现及许可证](../Sources/Packages/Sources/CArgon2/README.md)随源码保存。CryptoKit 负责 HKDF、AES-GCM、HMAC、HPKE 和 SSH 签名。硬件仅封装 K，未经明确选择不会保存快速解锁凭据 |
| [进程边界](../Sources/SecretAgent/App.swift) | 主程序在后台启动和唤起唯一的工作窗口。Agent 发出就绪通知以补齐冷启动时机，登录项变更由主程序显示本机确认框。显示请求不触发解密、签名或自动登记。现存解析 XPC 双向限定签名，依赖正确签名的内嵌服务。未增加远程管理接口 |
| [授权](../Sources/Packages/Sources/SecretAgentKit/AuthenticationHandler.swift) | AES-GCM 策略快照放在 Agent 容器内，当前快照 ID、版本、摘要和密钥保存在 Agent 专用本机钥匙串。授权仅在内存存在，认证等待上限 120 秒，活动最多 100 条。修改规则会清除当前授权，重新认证后提交 |
| [来源和目标](../Sources/Packages/Sources/SecretAgentKit/AuthorizationPolicy.swift) | 计时复用要求可核验的签名链。系统 ssh 需验证每条连接的 session-bind，按远端账户和主机公钥隔离。系统 ssh-keygen 按 SSHSIG namespace 隔离。未知链、转发、未绑定和证书请求均不复用。若无法排除已保存的拒绝项，拒绝该密钥请求 |
| [通知](../Sources/SecretAgent/Notifier.swift) | 默认同一范围内 3 秒聚合，也可每次、仅首次或静默。启动时只读取通知权限，用户可在「本机设置」主动开启。通知只含次数，不附带批准、延期或解密入口 |
| [加密备份](../Sources/Packages/Sources/VaultKit/KeyBackup.swift) | 只备份已启用的软件密钥，文件同时加密公钥、名称、两类备注和私钥。备份和恢复另需系统认证与库主密码，文件独立密码至少 12 个字符。不备份密钥库主密钥、设备凭据或授权。离线验证仅返回指纹。具体格式见[规划](KCSSHAgent-Plan.md) |
| 兼容性 | 保留本机硬件密钥和智能卡。「连接配置」中的硬件密钥选择器与 iCloud 密钥分开。云密钥的 SSH 和 Git 配置在密钥详情中查看。没有执行旧库迁移。已停用上游更新。通用私钥文件导入导出、批量备份和 Libghostty 客户端继续延后 |

## Review 和回归

- 根据 [Apple 的 SecItemCopyMatching 约束](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)，同步库、本机硬件和证书先枚举属性，再限定访问组、服务、同步范围和账户读取各条记录。枚举中途条目消失会中止读取，避免将异常识别为空库。
- 修复两个 Release XPC 目标沿用上游签名团队和主程序、登录项固定使用上游描述文件名的问题。六个目标统一使用本工程团队设置。Debug 使用本地数字版本号，避免显示 CI 占位符。
- [侧栏与导航](../Sources/Secretive/Views/Views/ContentView.swift) 和 [详情区](../Sources/SecretAgent/VaultWindow.swift) 由 Agent 持有。主程序以后台模式运行，避免启动过程中提前退出导致内置 Agent 被系统终止。重复激活不改变已有选择。Debug 在工程内运行时不显示应用目录警告，Release 在本机设置中提示安装位置。
- 签名版实测发现，XPC 连接在取不到团队标识时失败。服务身份和来源追踪两处读取签名信息的调用均显式请求 [签名信息](https://developer.apple.com/documentation/security/code-signing-information-flags)。修复后，双向签名限制下的 Agent 输入解析和第三方 App 身份校验通过。
- 修复自动刷新中断设备登记、窗口关闭取消本机停用的问题。停用和忘记设备先撤销授权，再完成已经确认的本机写入。
- 修复原先共享连接状态的问题，每个 socket 各持有一个 Agent。按帧长度重组拆包与粘包，拒绝超限数据。连接断开取消等待。在签名前及返回结果前重新核对来源、代次、授权有效性和密钥记录。
- 同一计时授权下，单个连接断开只取消自己的等待。首次交付前有请求写回失败时，其他请求仍可交付。全部放弃时清除未使用的授权。签名服务报错时撤销对应上下文，任务取消除外。
- 远端只改主密码时，已核验且内容未变的公钥继续发布。收到新库头会撤销旧授权，签名前必须用新密码或已登记的设备凭据核验新库头。内存双库测试覆盖两条路径，硬件用例使用无需交互的临时 Secure Enclave 密钥。公钥清理按同一目录内的文件名比对，覆盖父目录含符号链接的情况。
- 将旧的按密钥保持解锁改为应用签名身份、工具链、密钥、用途和目标共同约束。相同范围的并发请求仅共享认证。锁屏、睡眠、切换用户和撤销会使对应上下文失效。检查请求时发现用户会话已失效会立即清空授权。交付前锁定会丢弃签名，socket 写入失败不计成功，不发送成功通知。实际平台事件仍需真机验证。
- 加入旧记录回放测试。在完整扫描中发现原记录消失或已被新版替换后，旧版即使再次出现也需手动启用。修复前，两种情况都能用原字段密钥签名。修复后，重启也无法自动恢复授权。单次读取失败保留本机索引和公钥文件，首次成功恢复时即便结果为空也会通知公钥文件更新。文件发布失败后界面隐藏路径并提供刷新重试。
- 签名前及交付前均要求唯一的公钥匹配、相同的存储实例及相同的密钥记录。智能卡在审批期间拔出时，缺失令牌会返回错误。测试替身不再提供创建永久测试密钥或输出私钥的调试方法。
- 处理远端改密、漏收中间版本、写入中断、删除标记先到和策略回退。硬件路径使用独立的库头 MAC 校验新库头。只在可判定前后版本时释放写入检查点。冲突不会自动覆盖。无法保证识别钥匙串和文件同时一致回滚，也无法撤销已经离线复制的私钥。
- 修复主应用与 Agent 的访问组边界。私有数据使用签名授予 Agent 的应用标识，缺少权限时拒绝。公钥清理只处理预期命名的普通文件，保留不相关文件及符号链接。参考 [Apple 钥匙串访问组](https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps) 和 [可同步属性](https://developer.apple.com/documentation/security/ksecattrsynchronizable)。
- 协议与验签用例依据 [OpenSSH Agent 扩展](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.agent) 和 [SSHSIG 格式](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig)。

## 可复现验证

在当前单 worktree 的仓库根目录执行。多 worktree 时按目录名隔离 DerivedData。未签名包用于工程检查，不能用于验收钥匙串、XPC 或系统认证。

```bash
project=Sources/Secretive.xcodeproj
derived="$PWD/.noindex/DerivedData"
xcodebuild -project "$project" -derivedDataPath "$derived" -scheme PackageTests \
  -destination 'platform=macOS,arch=arm64' -parallel-testing-enabled NO test
swift test --scratch-path "$PWD/.noindex/SwiftPM"
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages"
IDEEnableNewPackagePIFBuilder=NO xcodebuild -project "$project" -derivedDataPath "$derived" \
  -scheme Secretive -configuration Release -destination 'generic/platform=macOS' \
  CODE_SIGNING_ALLOWED=NO build
```

### 本机开发签名验收

需要已配置开发签名的 Mac。仅测试脚本依赖 Go 1.26 或更高版本，应用本身不依赖 Go。首次执行需要下载 [Go SSH 库](https://pkg.go.dev/golang.org/x/crypto/ssh)及其依赖，版本与摘要固定在 [go.mod](../Scripts/sshfixture/go.mod) 和 [go.sum](../Scripts/sshfixture/go.sum)，缓存保留在工程的 `.noindex/Go`。以下命令沿用上面的路径，目标架构为本次测试机的 arm64e。先构建独立测试 Agent，再构建普通主程序。普通构建中没有测试入口。脚本不启动登录项或请求通知权限，只有显式选择交互模式才会弹出 Touch ID。

```bash
xcodebuild -project "$project" -derivedDataPath "$derived" -scheme SecretAgent \
  -configuration Debug -destination 'platform=macOS,arch=arm64e' \
  'OTHER_SWIFT_FLAGS=$(inherited) -D KCSSH_SIGNED_CHECKS' build
KCSSH_TEST_STORAGE=memory /bin/zsh -f Scripts/verify_signed_agent.zsh "$derived"

xcodebuild -project "$project" -derivedDataPath "$derived" -scheme Secretive \
  -configuration Debug -destination 'platform=macOS,arch=arm64e' build
codesign --verify --deep --strict "$derived/Build/Products/Debug/KCSSH.app"
```

[测试入口](../Sources/SecretAgent/SignedChecks.swift) 仅在 Debug 且明确编译 `KCSSH_SIGNED_CHECKS` 时启用。[测试脚本](../Scripts/verify_signed_agent.zsh) 使用随机生成的主密码和两把新密钥。它在受限的临时目录中创建测试主机密钥、公钥、签名和管道测试程序，结束时清理。测试不会连接外部 SSH 服务器、执行远程命令或读取用户的 SSH 配置。

- 以上命令在内存中保存测试库与策略。使用带签名的 Agent、真实 XPC、Unix socket 和系统客户端。离屏检查 13 个场景，覆盖详情、新建、编辑、授权、规则、活动、本机设置、连接、硬件、关于和签名请求。另在 1000 × 690 和 820 × 540 两种尺寸检查空密钥库，确认未配置授权时提示条紧贴详情区顶部。离屏渲染不包含系统合成的完整侧栏及工具栏，另用前台窗口验证。PNG 在 `.noindex/artifacts/mac-ui/`。
- 在解锁的 Mac 上验证真实钥匙串时，把上面的内存测试命令换成 `KCSSH_TEST_STORAGE=keychain /bin/zsh -f Scripts/verify_signed_agent.zsh "$derived"`。应看到 `TRACE storage=Keychain`。脚本使用两个隔离的 UUID 命名空间，可同步条目可能短暂到达同一账户的其他设备。锁屏时不会降低保护等级或自行切换到内存模式。
- 签名测试在清理前后使用 [kSecAttrSynchronizableAny](https://developer.apple.com/documentation/security/ksecattrsynchronizableany) 独立查询两个测试库和一个测试授权策略的属性。检查访问组、[同步开关](https://developer.apple.com/documentation/security/ksecattrsynchronizable)、解锁条件和条目数量。该检查只取属性，查询范围限定到当次的 15 个测试服务。清理后任一服务有残留均判失败。
- 默认预期 22 条系统 ssh-keygen 签名。首次逐次确认，写入独立 15 分钟规则并重载，串行 10 次，撤销后再签 1 次，再次撤销后同时启动 10 个进程。每条消息互不相同，分别验签和核对指纹。
- [本地 SSH 测试服务](../Scripts/sshfixture/main.go) 通过 [OpenSSH ProxyCommand](https://man.openbsd.org/ssh_config#ProxyCommand) 和标准输入输出完成通信，不监听端口。固定本次测试主机公钥，只接受测试身份和固定请求，返回预定文字。系统 ssh 分别用 P-384 和 Ed25519 完成 3 次登录，校验独立会话绑定和计时授权。
- 从包含无法核验的进程的调用链执行测试时，可以在路径参数后指定 `--expect-restricted`，预期两次文件签名和六次登录均单独确认。两种模式均自动提供测试密码，计数反映 Agent 的认证请求和通知决策，不表示系统弹窗数量。

### Touch ID 交互测试

在解锁且已配置 Touch ID 的 Mac 上，将上面的内存测试命令替换为以下命令。使用系统能核验的应用调用链。测试仅在独立的临时库中登记快速解锁，完成后继续执行前面的普通主程序构建命令。

```bash
KCSSH_TEST_STORAGE=keychain KCSSH_TEST_TOUCH_ID=1 /bin/zsh -f Scripts/verify_signed_agent.zsh "$derived"
```

1. 出现「允许此 Mac 快速解锁 SSH 密钥库」时，用 Touch ID 确认登记。测试使用当前生物识别集合保护的 Secure Enclave 密钥。
2. 出现「KCSSH 测试 2/3」时，再次按 Touch ID，随后移开手指。系统 ssh-keygen 在 15 分钟规则下连续请求 10 次签名。测试会立即撤销授权。
3. 出现「测试 3/3」时，点「点此取消」。脚本同时检查系统取消结果、Agent 拒绝响应、签名输出和授权计数。若用指纹批准了第三次签名，取消用例会失败，临时条目仍会清理。

### 验证结果

本机 Xcode 27.1 默认 Release 构建中，部分 XPC 目标请求 x86_64，而 Swift 包缺少该切片。Release 命令复用仓库 [Release 工作流](../.github/workflows/release.yml) 的 `IDEEnableNewPackagePIFBuilder=NO`，只影响本次构建。另一次使用显式 `'ARCHS=arm64 arm64e x86_64'` 也能构建成功。主程序与内置登录项位于 `KCSSH.app/Contents/Library/LoginItems/KCSSH Agent.app`。

| 检查 | 本轮结果 |
| --- | --- |
| Xcode PackageTests 与 Sources/Packages SwiftPM | 各 93 项通过，VaultKit 18、SSHProtocolKit 11、Brief 20、SecretKit 4、SecretAgentKit 40。参数化测试按测试函数计数 |
| 根目录 SwiftPM | 33 项通过，与 Xcode 套件部分重叠，不单独覆盖 Agent 授权 |
| [钥匙串查询](../Sources/Packages/Tests/SecretKitTests/PasswordItemReaderTests.swift) | 用测试替身检查同步与本机查询参数、跨访问组及扫描中途缺失。已用签名 Agent 验证真实读写，详见本表下方的签名结果 |
| [主密码派生](../Sources/Packages/Tests/VaultKitTests/VaultTests.swift) | 固定 16 字节盐，使用含中文的 UTF-8 测试密码。与 [OpenSSL Argon2id](https://docs.openssl.org/master/man7/EVP_KDF-ARGON2/) 4.1.0 独立计算的 32 字节结果一致。运行 App 无需安装 OpenSSL |
| [硬件封装](../Sources/Packages/Tests/VaultKitTests/DeviceWrapTests.swift) | 本机使用 [CryptoKit Secure Enclave P-256](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey) 临时密钥实测 HPKE 解封及改密后解封。换硬件密钥、换库或篡改模式会失败。此单元测试不触发 Touch ID |
| 真实 Touch ID 交互 | 专用签名版通过实际登记和硬件解封。首次测试密码签名后，计时规则内的 10 个独立进程触发 1 次 Touch ID、9 次复用和 1 次通知决定，11 条 P-384 签名全部验签成功。撤销后的新提示由用户取消，Agent 拒绝签名，无签名输出、授权和新增成功通知。删除临时设备凭据后，两种算法共 6 次本地 SSH 登录通过，15 个测试服务清理后无残留 |
| [OpenSSH 互操作](../Sources/Packages/Tests/VaultKitTests/OpenSSHTests.swift) | 系统 ssh-keygen 成功验证两种算法的 SSHSIG，且指纹一致 |
| [Agent 链路](../Sources/Packages/Tests/SecretAgentKitTests/VaultSigningTests.swift) | 系统 ssh-keygen 经真实 Unix socket 请求 P-384 签名。Git 在隔离仓库中调用系统 ssh-keygen，经同一套 Agent 接口完成 P-384 和 Ed25519 提交签名及 [git verify-commit](https://git-scm.com/docs/git-verify-commit) 验签。测试使用内存存储、独立 socket 和进程内解析器，没有使用用户凭据或修改工作仓库历史 |
| [并发签名](../Sources/Packages/Tests/SecretAgentKitTests/VaultSigningTests.swift) | 模拟同一可信应用的 10 个不同子进程，分别验证 SSH 登录与 SSHSIG 两组请求。登录组逐条验证独立的 session-bind，并覆盖两种 publickey 登录载荷。每组仅一次密码交互、九次复用、十个独立签名全部验签通过。这些请求没有建立远程网络连接 |
| [来源变化](../Sources/Packages/Tests/SecretAgentKitTests/AgentTests.swift) | 在签名前、交付前分别模拟密钥移除、同公钥重复来源及存储实例替换，检查全部拒绝交付且不计成功。实际智能卡拔插待验收 |
| [策略与通知](../Sources/Packages/Tests/SecretAgentKitTests/ScopedAuthorizationTests.swift) | 串行、并发、超时、异常拒绝、来源与目标隔离、撤销、过期、批量关闭与阈值、逐项选择、签名交付前锁定、写入失败、规则回退、损坏和通知计数通过。未测系统横幅实际显示 |
| [同步及损坏](../Sources/Packages/Tests/VaultKitTests/RecordTests.swift) | 两个独立模拟存储验证了批量启用的完整性与设备隔离、停用时关闭窗口、删除标记晚到、旧记录重新出现、改名、备注、改密、删除、过期写入、版本跳跃、检查点、未知字段及逐字节篡改。本行用例只使用内存存储 |
| 构建及签名 | Apple Development 签名的 Debug 主程序、Agent、内嵌 XPC 通过整包和逐项签名校验。核对了两个 App 的标识与访问组。普通 Debug 和 Release 均不含测试入口，验签脚本会在启动普通 Agent 前退出。另有未签名的 arm64、arm64e、x86_64 通用 Release。未做 Developer ID 分发签名或公证 |
| 签名后的本机钥匙串 | Agent 专用访问组内实际创建、编辑、重新读取并删除可同步密钥，修改明文备注后仍能解密原秘密备注。授权策略在独立的仅本机条目和加密文件间更新、重载成功。锁屏时系统拒绝创建仅限解锁时访问的策略条目，返回 `-25308`，解锁后通过 |
| 签名版验证环境 | 解锁后，使用 `win.tools4me.kcsshagent.SecretAgent` 和真实数据保护钥匙串，可信和无法核验的调用链均完成下列签名、登录、授权、改密及恢复测试。测试自动提供随机密码。第二个库与第一个库位于同一台 Mac，测试代码仅复制可同步记录，未验证 iCloud 上传或跨设备送达 |
| 系统属性与清理 | 两组测试均从系统回读确认库头、密钥和删除标记启用同步且为 `WhenUnlocked`。启用索引、版本检查点和授权策略均关闭同步且为 `WhenUnlockedThisDeviceOnly`。未登记快速解锁凭据。每组清理后复查 15 个测试服务，可同步与本机条目均为 0 |
| 签名版串行和并发 | ChatGPT 经 Codex 和系统 zsh 到 ssh-keygen 的调用链可验证。串行 10 个进程、并发 10 个进程各触发 1 次测试密码请求、9 次复用和 1 次通知决定。撤销后重新请求密码。总计 22 条独立签名全部通过系统验签 |
| 签名版 SSH 登录 | 两种算法共 6 次真实本地 SSH 登录，每种算法都检查 3 个不同的 session-bind。首次默认审批，设置规则后再审批一次，此后同一主机和用户可复用 |
| 不可核验的调用链 | 经本机无法核验的 Python 进程调用，2 次系统文件签名和 6 次 SSH 登录均独立审批，复用为 0 |
| 备份、改密和隔离 | 两种算法的加密文件可经离线验签、恢复、启用和签名，密钥 ID 改变，指纹与备注保留。错误密码、损坏、超限、指纹不匹配、重复公钥均不覆盖原记录。签名版验证改密、旧密码拒绝、批量启用、单机停用、删除标记先到、删除后恢复默认停用 |
| Mac 界面与配置 | 开发签名版检查冷启动、重复打开、关闭后重开、侧栏导航、本机新建后 Esc 取消、⌘,、关于和取消登录项确认。隔离数据检查编辑、取消签名及锁定后退出编辑。此次界面验收期间系统钥匙串一度不可用，未操作个人密钥库。系统 ssh -G 验证生成的主机配置，临时 Git 仓库执行相同的本地签名配置并验证两种算法的提交签名。没有修改用户或当前工程的 Git 配置 |

## 仍需真机验收

1. 普通签名版还需完整验收登录项注册与开机启动、菜单栏、从设置页取消设备登记、备份文件选择及保存、实际智能卡拔插、系统横幅和拒绝通知后的行为。
2. 两台 Mac 用同一 Apple 账户和独立本机授权测试。检查首机创建、次机密码解锁、错误密码、设备封装互不可用、硬件验证及取消、改密、断网和删除传播。
3. 在外部授权测试服务器上复核 ChatGPT 和 Terminal 的真实用户环境、主机密钥及登录流程。验证锁屏、睡眠、用户切换和撤销期间没有待交付签名。仅凭成功通知次数无法判定系统认证次数。
