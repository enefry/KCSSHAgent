# KCSSH 开发与验证

基线为 Secretive `4a54399`，最低系统 macOS 15。首轮已实现密钥库、Agent、管理界面和应用授权。开发签名版已在解锁的 Mac 上使用真实钥匙串的隔离条目完成免交互测试和 Touch ID 签名验收。双机同步和部分界面操作仍待验收，请使用新建的专用测试密钥。原始设计与完整验收清单见 [规划](KCSSHAgent-Plan.md)。

macOS 只构建一个 **KCSSH.app**，使用 **KCSSHMac** Scheme。主程序直接运行签名服务、密钥库和终端，并内嵌 XPC 服务。

钥匙串服务名取自当前构建的基础 Bundle ID。默认密钥库头为 `win.tools4me.kcsshagent.v1.header`，每把同步密钥各有一条 `win.tools4me.kcsshagent.v1.key` 记录，本机授权策略使用 `win.tools4me.kcsshagent.policy.v2`。在“钥匙串访问”的 iCloud 或本地项目中可以尝试搜索该前缀。切换到新前缀后，第一台 Mac 需重新建库并配置本机授权。快速解锁可按需重新登记。应用不会自动迁移或清除早期开发版的数据。

## 第一次运行

1. 用同一开发团队和同一组 Bundle ID 签名。主程序保留 [Config.xcconfig](../Sources/Config/Config.xcconfig) 中 `SECRETIVE_BASE_BUNDLE_ID` 追加 `.SecretAgent` 的标识，服务器数据保留 `.Host` 钥匙串组和服务名。[XcodeGen 工程](../Sources/project.yml) 的各目标共用签名团队。可在被 Git 忽略的 `Sources/Config/OpenSource.xcconfig` 中设置 `SECRETIVE_DEVELOPMENT_TEAM_OSS` 和 `SECRETIVE_BASE_BUNDLE_ID_OSS`。[配置脚本](../configure_team_id.sh) 只写入开发团队，基础标识默认取工程配置。如果需要自定义基础标识，运行脚本后再设置覆盖值。改变标识可能使旧的访问组不可见。[本地构建脚本](../Scripts/build.sh) 默认使用开发签名。
2. 在系统设置中启用 iCloud 密码与钥匙串。打开 KCSSH 会直接进入「iCloud 钥匙串」。关闭窗口后，可从菜单栏的盾牌图标再次打开。登录时启动须在「本机设置 → 管理登录项」中另行确认。详见[窗口操作说明](../Design/DESIGN.md)。
3. 进入「应用授权」，首次使用须本机认证后初始化。已配置的机器如果报错，应先重试读取并检查签名、钥匙串和策略文件。重建会清空已有规则，包括拒绝规则。
4. 第一台 Mac 创建密钥库，设置至少 12 个字符的独立长密码。新建密钥默认选中 ECDSA-384，另可选 Ed25519。名称、明文备注、指纹和公钥可在库锁定时预览。敏感内容请写在秘密备注中。建库时，支持 Secure Enclave 的 Mac 默认开启快速解锁并选中「仅当前生物识别」。可以关闭或改选「生物识别或系统密码」。取消本机验证不影响建库。也可稍后从「本机设置」开启或忘记本机凭据。
5. 第二台 Mac 等待记录到达，勿重复建库。通过独立可信途径核对指纹，打开「选择并启用密钥」，勾选要使用的密钥，输入一次主密码。启用后可复制公钥和查看 OpenSSH 公钥文件路径。若勾选记住本机，还须独立完成系统验证。取消登记仍可使用主密码。App 规则须在每台机器单独设置。
6. 在已启用的密钥详情中打开「连接与签名」，可复制密钥片段，放入已有的 SSH 主机段，也可复制终端环境变量及 Git 仓库级签名命令。完整配置在「SSH → 服务器 → … → OpenSSH 配置」中按服务器保存和复制，详见[使用说明](SSH-Terminal.md)。程序不会自动修改现有 SSH 或 Git 配置。首次审批可选仅本次、1、5、15、30、60 分钟、一天、一周、一个月或永远。勾选「记住规则」后可选择范围。「本机设置」可调整已有规则的审批方式。「最近活动」可设置始终拒绝。计时从首次成功交付开始。菜单栏可单项撤销或立即锁定。
7. 在密钥详情选择「更多操作 → 创建加密备份」，使用独立密码保存单把软件密钥。可在「本机设置 → 加密备份 → 验证或恢复」中离线检查文件。提交恢复前必须核对指纹，恢复后需单独启用。

若遇到连续提示，先看侧栏「最近活动」中的签名、认证请求、授权复用、通知四项计数。点击请求整行即可查看授权。已验证请求默认编辑当前应用、密钥和精确目标的规则，可以选择每次确认、1 / 5 / 15 / 30 / 60 分钟、一天、一周、一个月、永远或拒绝，也可以切换到当前密钥、所属组或全部密钥并设置通知。保存规则需认证，计时从成功签名开始。撤销只结束该调用链和目标的当前授权，保留规则。仅逐次审批的请求会显示原因，例如未绑定会话、转发连接、来源签名无法核验。调用链中有无法核验的程序时，界面在可安全显示的情况下指出首个程序的文件名。该提示不包含目录或命令行参数。相同应用名称不足以共享授权。默认汇总通知不会自动延长授权。

## 批量备份或还原 iCloud 密钥

Mac 在「iCloud 钥匙串」列表或「本机设置」点「批量备份或还原 iCloud 密钥」。iOS 在服务器列表点云锁按钮。还原前须有可用的目标库，首次使用可在 Mac 建库后等待同步。

1. **导出**　默认全选本机已同步的 iCloud 软件密钥，含尚未在本机启用的密钥，可取消勾选。确认数量和指纹，输入当前主密码，通过系统认证，将 `.kcsshkeys` 文件保存到选定位置。文件含私钥和两类备注，不含 Secure Enclave 密钥、分组、授权、服务器配置和登录密码。
2. **还原**　选择批量文件，输入导出时的主密码，点「验证备份」。核对名称和指纹后点「还原」并通过系统认证。如果主密码已更改或目标库使用其他密码，先打开「当前主密码与导出时不同」，再输入目标库主密码。
3. **检查结果**　已有指纹会跳过，保留当前记录和启用状态。新记录默认停用，需在使用设备上另行启用。若写入中断，先刷新再用相同文件重试。请避免多台设备同时还原同一份备份。
4. **保管文件**　批量备份独立于钥匙串同步。改密或删除密钥不会使旧备份失效。导出时的主密码遗失后，无法通过快速解锁还原该文件。单把密钥的 `.kcsshbackup` 文件仍使用原有的独立密码和还原入口。

## 验证主密码和重建密钥库

Mac 打开「本机设置 → 解锁与恢复 → 验证主密码」，iOS 点服务器列表上方的锁盾按钮。两端使用同一个只读检查，不连接 SSH、不启用密钥。对照两端的「密钥库头版本」，它是密钥库头摘要的前 12 位十六进制字符，仅用于区分同步版本。版本不同请先检查同步。点眼睛可以查看当前输入，展开「检查输入字符」可检查空白、不可见字符和全角字符等。主密码按原始 UTF-8 验证，不会自动修剪或替换字符。Touch ID 解锁成功只能验证本机设备凭据。

只有在确认旧库可以丢弃，且所有服务器另有登录方式时，才使用 Mac 上的「清空并重建密钥库」。核对密钥名称和指纹，输入 `DELETE` 和两次新主密码，确认后完成系统认证。已登记快速解锁的 Mac 可用本机凭据解锁旧库，未登记时仍须输入旧主密码。取消系统认证不会开始清空。请勿用实际使用中的密钥库做清空测试。

操作会删除旧库的密钥、备注和分组，同步到其他设备，并清理发起重建的 Mac 上对应的快速解锁和授权关联。保留硬件密钥、服务器配置和保存的 SSH 密码。重建后需自行新建或恢复密钥、在服务器上部署公钥、更新目标及跳板机的密钥选择，再按需登记快速解锁。重建期间不要在其他设备编辑旧库。钥匙串多条记录不能一起原子提交，发生中断时先刷新检查，其他设备可能需要等待同步。

## 实现边界

| 部分 | 当前行为 |
| --- | --- |
| [密钥库](../Sources/Packages/Sources/VaultKit/) | 每个库一个密码封装的库头，每把 SSH 密钥占一条可同步记录。删除标记独立保留。本机权限、索引和恢复信息不参与同步 |
| [本机启用索引](../Sources/Packages/Sources/VaultKit/PublicationIndex.swift) | 每个库的选择在本机钥匙串一次提交。批量启用前逐项复算指纹、试签并验签。只接受与启用记录和本机检查点完全一致的版本。看见删除标记就停用，核实标记及原记录后将 ID 记为已删除 |
| [字段编码](../Sources/Packages/Sources/VaultKit/SSHKeyRecord.swift) | 记录最多 4096 字节。按顺序编码 1 名称、2 明文备注、3 创建时间、4 修改时间、5 算法、6 SSH 公钥、7 SHA-256 指纹、8 私钥、9 秘密备注。名称最多 160 字节，两类备注分别最多 1024 个 UTF-8 字节。字段标志位 0 表示必需理解，位 1 表示加密。保留未知可选字段 |
| [密码与设备](../Sources/Packages/Sources/VaultKit/VaultFormat.swift) | 随机 256 位 K。Argon2id v1.3 使用 64 MiB、3 次迭代、4 条通道、16 字节盐、32 字节输出。[参考实现及许可证](../Sources/Packages/Sources/CArgon2/README.md)随源码保存。CryptoKit 负责 HKDF、AES-GCM、HMAC、HPKE 和 SSH 签名。硬件仅封装 K，仅在勾选快速解锁并通过独立的本机验证后才保存凭据 |
| [进程边界](../Sources/SecretAgent/App.swift) | 主程序统一管理密钥库、SSH 和审批窗口，登录项使用 SMAppService.mainApp 并保留本机确认框。显示请求不触发解密、签名或自动登记。现存解析 XPC 双向限定签名，依赖正确签名的内嵌服务。未增加远程管理接口 |
| [授权](../Sources/Packages/Sources/SecretAgentKit/AuthenticationHandler.swift) | AES-GCM 策略快照放在 Agent 容器内，当前快照 ID、版本、摘要和密钥保存在 Agent 专用本机钥匙串。授权仅在内存存在，认证等待上限 120 秒，活动最多 100 条。规则变更经认证后提交，仅撤销生效策略发生变化的授权 |
| [来源和目标](../Sources/Packages/Sources/SecretAgentKit/AuthorizationPolicy.swift) | 计时复用要求可核验的签名链。系统 ssh 和 Mac 内置 SSH 需验证每条连接的 session-bind，按远端账户和主机公钥隔离。系统 ssh-keygen 按 SSHSIG namespace 隔离。未知链、转发、未绑定和证书请求均不复用。若无法排除已保存的拒绝项，拒绝该密钥请求 |
| [通知](../Sources/SecretAgent/Notifier.swift) | 默认同一范围内 3 秒聚合，也可每次、仅首次或静默。启动时只读取通知权限，用户可在「本机设置」主动开启。通知只含次数，不附带批准、延期或解密入口 |
| [加密备份](../Sources/Packages/Sources/VaultKit/KeyBackup.swift) | 只备份已启用的软件密钥，文件同时加密公钥、名称、两类备注和私钥。备份和恢复另需系统认证与库主密码，文件独立密码至少 12 个字符。不备份密钥库主密钥、设备凭据或授权。离线验证仅返回指纹。具体格式见[规划](KCSSHAgent-Plan.md) |
| 兼容性 | Agent 仅注册密钥库和本机 Secure Enclave，不再注册智能卡。「连接配置」中的硬件密钥选择器与 iCloud 密钥分开。云密钥的 SSH 和 Git 配置在密钥详情中查看。没有执行旧库迁移。已停用上游更新。已支持批量加密备份，通用私钥文件导入导出继续延后 |

## Review 和回归

- 根据 [Apple 的 SecItemCopyMatching 约束](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)，同步库、本机硬件和证书先枚举属性，再限定访问组、服务、同步范围和账户读取各条记录。枚举中途条目消失会中止读取，避免将异常识别为空库。
- 修复两个 Release XPC 目标沿用上游签名团队和主程序固定使用上游描述文件名的问题。五个目标统一使用本工程团队设置。Debug 使用本地数字版本号，避免显示 CI 占位符。
- [侧栏与导航](../Sources/Secretive/Views/Views/ContentView.swift) 和 [详情区](../Sources/SecretAgent/VaultWindow.swift) 和终端共用一个应用生命周期。重复激活不改变已有选择。Debug 在工程内运行时不显示应用目录警告，Release 在本机设置中提示安装位置。
- 签名版实测发现，XPC 连接在取不到团队标识时失败。服务身份和来源追踪两处读取签名信息的调用均显式请求 [签名信息](https://developer.apple.com/documentation/security/code-signing-information-flags)。修复后，双向签名限制下的 Agent 输入解析和第三方 App 身份校验通过。
- 修复自动刷新中断设备登记、窗口关闭取消本机停用的问题。停用和忘记设备先撤销授权，再完成已经确认的本机写入。
- 修复原先共享连接状态的问题，每个 socket 各持有一个 Agent。按帧长度重组拆包与粘包，拒绝超限数据。连接断开取消等待。在签名前及返回结果前重新核对来源、代次、授权有效性和密钥记录。
- 同一计时授权下，单个连接断开只取消自己的等待。首次交付前有请求写回失败时，其他请求仍可交付。全部放弃时清除未使用的授权。签名服务报错时撤销对应上下文，任务取消除外。
- 远端只改主密码时，已核验且内容未变的公钥继续发布。收到新库头会撤销旧授权，签名前必须用新密码或已登记的设备凭据核验新库头。内存双库测试覆盖两条路径，硬件用例使用无需交互的临时 Secure Enclave 密钥。公钥清理按同一目录内的文件名比对，覆盖父目录含符号链接的情况。
- 将旧的按密钥保持解锁改为应用签名身份、工具链、密钥、用途和目标共同约束。相同范围的并发请求仅共享认证。锁屏或睡眠会清除认证上下文和解密材料，已生效的授权保留原截止时间。切换用户、离开控制台或手动锁定会清空授权。交付前锁定会丢弃签名，socket 写入失败不计成功，不发送成功通知。实际平台事件仍需真机验证。
- 加入旧记录回放测试。在完整扫描中发现原记录消失或已被新版替换后，旧版即使再次出现也需手动启用。修复前，两种情况都能用原字段密钥签名。修复后，重启也无法自动恢复授权。单次读取失败保留本机索引和公钥文件，首次成功恢复时即便结果为空也会通知公钥文件更新。文件发布失败后界面隐藏路径并提供刷新重试。
- 签名前及交付前均要求唯一的公钥匹配、相同的存储实例及相同的密钥记录。测试替身不再提供创建永久测试密钥或输出私钥的调试方法。
- 处理远端改密、漏收中间版本、写入中断、删除标记先到和策略回退。硬件路径使用独立的库头 MAC 校验新库头。只在可判定前后版本时释放写入检查点。冲突不会自动覆盖。无法保证识别钥匙串和文件同时一致回滚，也无法撤销已经离线复制的私钥。
- 修复主应用与 Agent 的访问组边界。私有数据使用签名授予 Agent 的应用标识，缺少权限时拒绝。公钥清理只处理预期命名的普通文件，保留不相关文件及符号链接。参考 [Apple 钥匙串访问组](https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps) 和 [可同步属性](https://developer.apple.com/documentation/security/ksecattrsynchronizable)。
- 协议与验签用例依据 [OpenSSH Agent 扩展](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.agent) 和 [SSHSIG 格式](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig)。

## 可复现验证

在当前单 worktree 的仓库根目录执行。多 worktree 时按目录名隔离 DerivedData。未签名包用于工程检查，不能用于验收钥匙串、XPC 或系统认证。

```bash
project=Sources/KCSSH.xcodeproj
derived="$PWD/.noindex/DerivedData"
xcodebuild -project "$project" -derivedDataPath "$derived" -scheme PackageTests \
  -destination 'platform=macOS,arch=arm64' -parallel-testing-enabled NO test
swift test --scratch-path "$PWD/.noindex/SwiftPM"
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages"
IDEEnableNewPackagePIFBuilder=NO xcodebuild -project "$project" -derivedDataPath "$derived" \
  -scheme KCSSHMac -configuration Release -destination 'generic/platform=macOS' \
  CODE_SIGNING_ALLOWED=NO build
```

### 本机开发签名验收

需要已配置开发签名的 Mac。仅测试脚本依赖 Go 1.26 或更高版本，应用本身不依赖 Go。首次执行需要下载 [Go SSH 库](https://pkg.go.dev/golang.org/x/crypto/ssh)及其依赖，版本与摘要固定在 [go.mod](../Scripts/sshfixture/go.mod) 和 [go.sum](../Scripts/sshfixture/go.sum)，缓存保留在工程的 `.noindex/Go`。以下命令沿用上面的路径，主程序在 Apple Silicon 上使用终端依赖支持的 arm64。先构建带测试入口的 KCSSH，再构建普通主程序。普通构建中没有测试入口。脚本不启动登录项或请求通知权限，只有显式选择交互模式才会弹出 Touch ID。

```bash
xcodebuild -project "$project" -derivedDataPath "$derived" -scheme KCSSHMac \
  -configuration Debug -destination 'platform=macOS' \
  'OTHER_SWIFT_FLAGS=$(inherited) -D KCSSH_SIGNED_CHECKS' build
KCSSH_TEST_STORAGE=memory /bin/zsh -f Scripts/verify_signed_agent.zsh "$derived"

xcodebuild -project "$project" -derivedDataPath "$derived" -scheme KCSSHMac \
  -configuration Debug -destination 'platform=macOS' build
codesign --verify --deep --strict "$derived/Build/Products/Debug/KCSSH.app"
```

[测试入口](../Sources/SecretAgent/SignedChecks.swift) 仅在 Debug 且明确编译 `KCSSH_SIGNED_CHECKS` 时启用。[测试脚本](../Scripts/verify_signed_agent.zsh) 使用随机生成的主密码和两把新密钥。它在受限的临时目录中创建测试主机密钥、公钥、签名和管道测试程序，结束时清理。测试不会连接外部 SSH 服务器、执行远程命令或读取用户的 SSH 配置。

- 以上命令在内存中保存测试库与策略。使用带签名的 Agent、真实 XPC、Unix socket 和系统客户端。内置客户端测试还使用独立测试主机签名和不同会话 ID，检查精确规则、跨连接复用、远程账户隔离、无效绑定降级与撤销。离屏检查 28 个场景，覆盖详情、新建、编辑、授权、规则、活动、已验证与受限请求的快捷授权面板、本机设置、连接、硬件、关于、首次审批、签名密码、受限请求、分组与同步权限确认。在 1000 × 690 和 820 × 540 两种尺寸检查空密钥库，确认未配置授权时提示条紧贴详情区顶部。离屏渲染不包含系统合成的完整侧栏及工具栏，另用前台窗口验证。PNG 在 `.noindex/artifacts/mac-ui/`。
- 在解锁的 Mac 上验证真实钥匙串时，把上面的内存测试命令换成 `KCSSH_TEST_STORAGE=keychain /bin/zsh -f Scripts/verify_signed_agent.zsh "$derived"`。应看到 `TRACE storage=Keychain`。脚本使用两个隔离的 UUID 命名空间，可同步条目可能短暂到达同一账户的其他设备。锁屏时不会降低保护等级或自行切换到内存模式。
- 签名测试在清理前后使用 [kSecAttrSynchronizableAny](https://developer.apple.com/documentation/security/ksecattrsynchronizableany) 独立查询两个测试库和一个测试授权策略的属性。检查访问组、[同步开关](https://developer.apple.com/documentation/security/ksecattrsynchronizable)、解锁条件和条目数量。该检查只取属性，查询范围限定到当次的 23 个测试服务。清理后任一服务有残留均判失败。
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

### 历史验证结果（独立 Agent 阶段）

当时的 Xcode 27.1 默认 Release 构建中，部分 XPC 目标请求 x86_64，而 Swift 包缺少该切片。Release 命令复用仓库 [Release 工作流](../.github/workflows/release.yml) 的 `IDEEnableNewPackagePIFBuilder=NO`，只影响本次构建。另一次使用显式 `'ARCHS=arm64 arm64e x86_64'` 也能构建成功。主程序与内置登录项位于 `KCSSH.app/Contents/Library/LoginItems/KCSSH Agent.app`。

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
| [来源变化](../Sources/Packages/Tests/SecretAgentKitTests/AgentTests.swift) | 在签名前、交付前分别模拟密钥移除、同公钥重复来源及存储实例替换，检查全部拒绝交付且不计成功。 |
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

## 应用授权 P1 验证

本阶段在 `279b260` 基础上新增 13 项解析器测试。子包 SwiftPM 与 Xcode `PackageTests` 各通过 107 项，其中 SecretAgentKit 53、VaultKit 18、SSHProtocolKit 11、Brief 20、SecretKit 5。根包 SwiftPM 通过 34 项，与子包部分重叠。下列结果只覆盖 P1 模型与现有路径回归。

[规则解析器](../Sources/Packages/Sources/SecretAgentKit/AuthorizationResolver.swift) 和[请求模型](../Sources/Packages/Sources/SecretAgentKit/PolicyRequest.swift) 在内存中验证多级授权，供后续审批和管理页共用。P1 验收时 Agent 仍走原有授权和存储路径。P2 已接入新版存储和规则解析。只有显式启用 `includeHost` 的来源追踪才继续查找嵌套应用的外层宿主。P3 中，建立套接字连接和签名前、交付前复核均启用相同的宿主追踪。

在仓库根目录运行 [AuthorizationResolverTests](../Sources/Packages/Tests/SecretAgentKitTests/AuthorizationResolverTests.swift) 可单独检查四级优先级、同级决策与通知、来源链、登录目标、签名用途、离线保留限制和策略变化。完整套件还在 `VaultSigningTests` 和 `AnySecretTests` 检查真实类型被包装后的密钥标识。

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" --filter AuthorizationResolverTests
```

合并前的开发签名 Debug 构建通过。`KCSSH.app` 和当时内嵌的 `KCSSH Agent.app` 分别通过 `codesign --verify --deep --strict`。检查两个产物的可执行文件、调试动态库及资源，均未发现 `SmartCardSecretKit` 符号或资源包。Agent 的调试动态库包含 `VaultKit` 和 `SecureEnclaveSecretKit` 符号。独立的智能卡包仍供原有类型擦除测试使用。

以下为本机安装样例。用 `codesign -dv` 读取签名字段，逐项运行 `codesign --verify --strict` 均通过。将这五个可执行文件路径分别传给 P1 的 `SigningIdentity.owner(of:)`，返回的团队和签名标识均与表中一致。这些值仅用于复核，不作为应用白名单。

| 可执行路径 | Team ID | 签名标识 |
| --- | --- | --- |
| `/Applications/Visual Studio Code.app/Contents/MacOS/Code` | UBF8T346G9 | `com.microsoft.VSCode` |
| `/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)` | UBF8T346G9 | `com.microsoft.VSCode.helper` |
| `/Applications/ChatGPT.app/Contents/MacOS/ChatGPT` | 2DC432GLL2 | `com.openai.codex` |
| `/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex` | 2DC432GLL2 | `codex` |
| `~/Applications/Sourcetree.app/Contents/MacOS/Sourcetree` | UPXU4CQZ5P | `com.torusknot.SourceTreeNotMAS` |

静态样例不能证明实际 SSH 调用链。P6 需分别从这些客户端触发请求，复核宿主、Helper、父进程关系和不同调用链的独立认证。混合分组测试使用库密钥和 Secure Enclave 的模拟引用。真实硬件认证与双机同步留到 P6 验收。

## 应用授权 P2 验证

[本机策略](../Sources/Packages/Sources/SecretAgentKit/PolicySnapshot.swift) 将四级规则、Secure Enclave 本机成员、各组可信版本及分叉证据、成员确认基线、待确认项与保留限制放在同一份加密快照中。当前授权不写盘。提交时写独立文件并回读，最后替换本机钥匙串锚点。读取失败、版本不支持或密文缺失时暂停签名，可重试或在系统认证后明确重建。没有导入早期开发版的调用链规则。

[分组存储](../Sources/Packages/Sources/VaultKit/GroupRepository.swift) 在建库时创建分组专用签名密钥。库主密钥负责验证元数据，写组时才能解封签名私钥。首次可信解锁后按库固定公钥。后台检查[每组完整签名快照](../Sources/Packages/Sources/VaultKit/GroupSnapshot.swift) 时无需主密钥。缺失、无效或旧记录不清除上次可信版本。没有签名元数据的早期开发库不会自动生成或迁移分组。

| 相对于基础 Bundle ID 的服务名 | 数据与访问范围 |
| --- | --- |
| `.v1.groupSigningMetadata` | 每库一条，可同步。包含公钥、版本、封装的签名私钥和认证标签 |
| `.v1.groupSnapshot` | 每组一条，可同步。包含名称密文、库密钥 ID 与完整指纹、父版本摘要及删除状态。成员引用可见，不包含本机硬件密钥 |
| `.v1.groupTrust`、`.v1.groupDraft` | 仅本机，保存公钥绑定和本机已签名的写入提案 |
| `.policy.v2` | 仅本机，保存当前策略文件的提交锚点 |

[分组专项测试](../Sources/Packages/Tests/SecretAgentKitTests/GroupSyncTests.swift) 覆盖两套隔离存储、首次信任、篡改、密钥版本回退、缺失与删除、跨组乱序、跳版、同版分叉、共同基线合并、重启、部分确认和提交失败恢复。每组编码上限为 4096 字节，每个库成员占 48 字节，17 字节组名加 80 个成员实测 4094 字节。超限拒绝整次更新，原记录不变。

### 本轮验证结果

- SwiftPM 子包和 Xcode `PackageTests` 各通过 120 项，其中 SecretAgentKit 66、VaultKit 18、SSHProtocolKit 11、Brief 20、SecretKit 5。SwiftPM 根包通过 34 项，部分与子包重叠。新增 13 项分组专项测试，串行创建测试库以免多组并行的密码派生影响审批计时用例。
- 首次签名集成测试超时，检查发现多个审批步骤重复核验嵌套签名。现在同一请求只解析一次来源，签名前和交付前仍分别核验当前进程链并重新解析策略。保留原测试超时，重新运行通过。
- 签名 Agent 分别用内存和真实钥匙串隔离条目通过本机集成测试。每次完成 22 条 P-384 签名与指纹核验、6 次本机 SSH 登录，覆盖改密后第二套存储首次解锁并固定分组公钥、无主密钥后台验签。
- 真实钥匙串测试回读了两套测试库和一份本机授权策略的属性。组签名元数据和快照可同步，固定公钥、本机写入提案与授权策略仅存本机。结束后以同步和本机两域查询，23 个随机测试服务均无残留条目。
- 本机可同步钥匙串条目成功写入并回读 4096、4097 和 16384 字节。达到本次 16 KiB 探测上限，未测到系统拒绝阈值。应用暂保留 4096 字节编码限制。
- 最终普通 Debug 构建中主程序与内嵌 Agent 均通过严格签名校验。内嵌 Agent 未包含 `--signed-checks` 入口，调试动态库中可以找到策略和分组模型，未发现智能卡模块符号。
- 本机集成测试通过复制可同步记录模拟另一设备。两台 Mac 的真实到达顺序、同步延迟、远端可写上限和硬件认证仍需 P6 验证。分组编辑和放宽确认的验证见下文 P5。首次使用新版策略须经本机认证初始化。

在完成专用签名构建后，可显式运行以下容量测试。仅在测试账号允许写入可同步的临时条目时使用。测试使用两套随机命名空间，结束时核对同步域和本机域。容量探测只验证当前 Mac 的本地写入及回读，不代表 iCloud 实际传输上限。

```bash
KCSSH_TEST_GROUP_LIMIT=1 KCSSH_TEST_STORAGE=keychain /bin/zsh -f Scripts/verify_signed_agent.zsh "$PWD/.noindex/DerivedData"
```

## 应用授权 P3 验证

[会话事件](../Sources/SecretAgent/App.swift) 分别记录锁屏和睡眠。两项均解除且原用户回到已解锁控制台后，先刷新密钥和本机策略，再允许请求。暂停时清除活动、解密材料和旧认证上下文。授权只保留到原截止时间，睡眠时间照常计入。切换用户、手动锁定、退出或重启后，旧授权不能恢复。

[生命周期测试](../Sources/Packages/Tests/SecretAgentKitTests/AuthorizationLifecycleTests.swift) 使用内存存储、可控时钟和异步认证回调。[Agent 测试](../Sources/Packages/Tests/SecretAgentKitTests/AgentTests.swift) 检查实际签名调用次数与交付边界。

| 场景 | 已验证的结果 |
| --- | --- |
| 锁屏叠加睡眠 | 只解除一种暂停时继续阻止签名。三条同目标请求共用一次恢复，一条断开不影响其余两条。原截止时间不变 |
| 取消、到期和迟到回调 | 用户取消后下次仍可恢复。恢复期间到期则走新审批，锁定前启动的认证不能为新会话建立授权 |
| 主密码重解锁 | 使用内存库创建 P-384 密钥。暂停后旧上下文无法使用签名材料，重新输入密码后可签名。停用立即清除该密钥授权 |
| 密钥及策略变化 | 审批中撤销和交付前移除密钥均能拦截旧结果。收到签名分组快照后，拒绝立即生效，移出拒绝组后仍待本机确认。其他密钥的期限不变 |
| 签名及交付错误 | 仅提供方明确报告签名前凭据失效时重建一次。未知签名错误撤销对应授权。写入失败不重签、不追加响应、不计成功 |
| [保存规则](../Sources/Packages/Sources/SecretAgentKit/PendingSave.swift) | 写入响应前登记，首次成功交付开始计时。按保存前后策略比较，已有精确例外不等待。用户取消或超时后立即唤醒排队请求，已批准批次可继续交付。全部交付失败不保存。写入回执丢失时核对新锚点和加密快照 |
| 临时授权 | 无关变更保留原期限。由未匹配变为命中相同时长的规则时撤销旧授权。审批期间组成员变化时，已验证的当前签名可交付，过时的组规则不保存 |

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'AuthorizationLifecycleTests|AgentTests.retryOnlyWhenProviderConfirmsSigningNeverStarted'
```

### P3 回归结果

- 上述命令通过 15 项专项测试，包含 14 项生命周期测试和 1 项 Agent 签名前重试测试。参数化测试按测试函数计数。
- SwiftPM 子包和 Xcode `PackageTests` 各通过 135 项，其中 SecretAgentKit 81、VaultKit 18、SSHProtocolKit 11、Brief 20、SecretKit 5。根包 SwiftPM 通过 34 项，部分与子包重叠。
- 开发签名 Agent 使用内存存储完成集成验证。系统 `ssh` 经本机私有管道完成 6 次登录，`ssh-keygen` 验证 22 份 P-384 签名及指纹。10 个并发进程共用一次新认证，复用 9 次。本轮未向真实 iCloud 钥匙串写入测试记录。
- 专用测试后重新构建普通 Debug 版，主程序与内嵌 Agent 通过 `codesign --verify --deep --strict`，Agent 可执行文件与调试动态库均未发现 `--signed-checks` 入口。

审批选择与保存认证通过测试回调驱动。主密码模式下，保存使用独立系统认证，默认限时 20 秒。首次审批窗口、保存失败提示与交互通道由 P4 接入。硬件移除使用模拟引用验证，真实锁屏、睡眠、切换用户、Touch ID 和双机 iCloud 到达顺序仍需 P6 实测。

## 应用授权 P4 验证

[审批窗口](../Sources/SecretAgent/PendingRequestsView.swift) 独立于密钥管理。签名与重解锁的密码输入绑定当前批次和输入请求。创建、编辑、备份和启用仍在管理窗口内完成。审批窗口关闭时可继续审批或拒绝全部，已交付的签名不撤回。会话锁定会清除两边的敏感输入。

| 场景 | 预期行为 |
| --- | --- |
| 首次审批 | 无有效偏好时预选仅本次。只在用户明确调整时长且签名成功交付后更新本机偏好。记住规则默认关闭，开启后可选精确目标、当前密钥、所在组、全部密钥 |
| 分组与全部密钥 | 不为显示组名额外解锁，按组 ID 核对。全部密钥含现有和未来的库密钥与本机 Secure Enclave 密钥。复用仅限本次精确目标和调用链 |
| 已有规则 | 新目标和授权到期均按本机设置处理。默认直接认证，简化审批可临时缩短，完整审批延长时须明确保存。保留的本机限制继续生效 |
| 受限请求 | 先检查拒绝规则。其余逐条显示受限原因，仅可拒绝或单次批准 |
| 并发与超时 | [审批队列](../Sources/Packages/Sources/SecretAgentKit/ApprovalQueue.swift) 先处理最早截止的批次，认证开始即固定成员。每条请求从收到完整帧起独立计时 120 秒。过期、取消或断连只移出对应请求 |
| 记住规则 | 设备认证一次批准签名和规则。主密码模式在签名交付后另行系统认证，20 秒含排队时间。保存失败提示部分成功，释放通道，不补发授权或重签 |

### 批次和延迟

[队列测试](../Sources/Packages/Tests/SecretAgentKitTests/ApprovalQueueTests.swift) 用可控时钟检查直接认证的「每次确认」规则。第 0、5、20 毫秒到达的三条请求在第 49 毫秒仍待收集，第 50 毫秒冻结。第 51 毫秒到达的请求单独认证。另测面板数量变化后旧按钮失效、重解锁期间到期、单条断连、保存超时和迟到回调。

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'ApprovalQueueTests|gitApprovalCollectionWindows'
```

[Git 实测](../Sources/Packages/Tests/SecretAgentKitTests/VaultSigningTests.swift) 用临时裸仓库、内存库和私有 socket 调用系统 Git 的 `commit-tree -S` 和 `verify-commit`。每轮每档测试单条及三条并发。测试注入已验证的应用身份和密码回调，记录首个签名帧到首次认证回调的耗时，不含用户操作时间。以下为三轮专项运行，期间机器也在运行 Xcode 测试。

| 收集窗口 | 单请求延迟中位数 | 三条并发时各轮认证次数 | 三条全部合并 |
| --- | ---: | --- | ---: |
| 40 ms | 43.4 ms | 2、2、2 | 0/3 |
| 50 ms | 52.7 ms | 1、2、2 | 1/3 |
| 60 ms | 64.5 ms | 1、2、2 | 1/3 |

保留 50 毫秒默认值。此样本中延长到 60 毫秒未增加全部合并的次数。进程调度和来源验证会影响实际进入队列的时间，三条同时启动的 Git 命令可能跨过冻结点。三轮共 36 个提交均通过验签，未产生可复用授权。

### P4 回归结果

- SwiftPM 子包通过 149 项，其中 SecretAgentKit 95 项。根包通过 34 项，部分重叠。Xcode `PackageTests` 首次全量通过 148 项。补充保存失败用例和认证文案断言后，Xcode 单独复跑审批队列 13 项全部通过。
- 在隔离存储中模拟规则提交失败。签名只交付一次，窗口提示保存失败，重新加载仍无新规则，再次访问要求重新审批。四级规则逐一核对了认证回调次数和范围文案。
- 开发签名版使用内存库完成 6 次 SSH 登录和 22 份 P-384 签名验证。10 个并发进程命中限时规则时仅触发一次新认证，复用 9 次。未使用真实 iCloud 钥匙串写入测试记录。
- 离屏图像 `view-13.png`、`view-14.png`、`view-15.png` 分别覆盖首次审批、签名密码与受限审批。测试调用管理窗口关闭回调，签名与重解锁输入均继续可用。实际前台焦点、关闭确认、Touch ID 次数及真实系统认证超时仍需交互验收。
- 普通 Debug 主程序和内嵌 Agent 通过严格签名校验。检查 Agent 可执行文件和调试动态库，均无 `--signed-checks` 入口。

## 应用授权 P5 验证

[授权管理](../Sources/SecretAgent/PolicyManagementView.swift) 和 [分组与待确认页](../Sources/SecretAgent/GroupManagementView.swift) 读取同一份[已提交的本机策略](../Sources/Packages/Sources/SecretAgentKit/AuthorizationManagement.swift)。应用签名身份、密钥的提供方标识与公钥指纹决定规则归属。名称只用于显示。按应用、按密钥和全局授权都能查看剩余时间、调用链并单独撤销当前授权。

| 入口 | 操作及验证重点 |
| --- | --- |
| 添加应用 | 静态验证所选应用。保存预设前和认证后再次检查签名身份。可选择 SSH 登录或 SSH 签名及四级范围。精确登录规则使用远端账户和主机公钥 SHA256 指纹，签名规则使用 SSHSIG 命名空间 |
| 最近活动 | 已完整验证的请求可以创建精确例外，包括上级规则拒绝的请求。来源或目标验证不完整时隐藏入口 |
| 按密钥 | 在已启用的库密钥或本机硬件密钥详情打开「查看应用授权」。检查直接规则、继承、精确例外、通知与保留限制。创建单密钥例外不修改原规则，删除例外后重新计算。编辑原组或全部密钥规则时核对影响范围 |
| 密钥组 | 新建组后可分别调整同步成员与本机硬件成员。解锁组名后按已验证的版本在内存中缓存，锁定时清除。未解锁时显示短 ID，确认页同时列完整 ID。分叉时比较两份记录，重新发布时绑定两个已签名版本。已删除组不能复活 |
| 待确认 | 本机限制与单密钥规则分开存储。收紧立即执行，放宽仅显示本机待办，不主动弹窗。勾选多项后只发起一次系统认证。提交前按最新快照重新检查选择，差异变更拒绝整批，无关成员变化可保留。保持原限制不增加单密钥规则 |
| 硬件成员 | 硬件归属只在本机策略中写入。保存前再次核对密钥仍然存在。移除硬件成员不改动同步快照。应用授权的计时与密钥自身的验证要求分别展示 |

### P5 专项回归

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'preset|explicitConflictResolution|managementCatalog|managementReview|pendingReviewHandles'
```

- [应用预设测试](../Sources/Packages/Tests/SecretAgentKitTests/AuthorizationResolverTests.swift) 在工程临时目录内编译未签名和临时签名的应用夹具，验证拒绝原因。使用系统 Terminal 验证 Apple 身份及所选应用与规则不相符时拒绝保存。
- [分组测试](../Sources/Packages/Tests/SecretAgentKitTests/GroupSyncTests.swift) 核对组规则与单密钥例外、硬件成员隔离、分叉重新发布、部分确认、保留后重载、取消与写入失败、认证期间无关更新和收紧。使用独立内存存储与认证回调。
- 离屏图位于 `.noindex/artifacts/mac-ui/`。按应用为 `view-1.png`，按密钥、密钥组、待确认、全局授权、组编辑和应用预设依次为 `view-16.png` 至 `view-21.png`。签名检查使用隔离的策略和分组副本，不依赖真实 iCloud 到达顺序。

### P5 回归结果

- SwiftPM 子包与 Xcode `PackageTests` 分别通过 155 项。SecretAgentKit 101、VaultKit 18、SSHProtocolKit 11、Brief 20、SecretKit 5。根包 SwiftPM 通过 34 项，部分重叠。
- 上述专项命令通过 6 项。补充硬件密钥在认证期间消失的断言后，SwiftPM 子包全部 155 项及 Xcode 对应单项再次通过。核对本机硬件成员的写入没有更改同步快照。
- 开发签名版以内存库通过 22 个离屏场景，核对保持原限制后其他精确授权继续有效、撤销后全局授权清空。系统 SSH 经本机私有管道完成 6 次登录，系统 ssh-keygen 验证 22 份 P-384 签名。未向真实 iCloud 钥匙串写入测试条目。
- 专用构建后重新生成普通 Debug 版。主程序和内嵌 Agent 均通过严格签名校验，Agent 主文件和调试动态库均未发现测试入口。

### P5 复审与修复

[专项回归](../Sources/Packages/Tests/SecretAgentKitTests/GroupSyncTests.swift) 使用独立内存库和模拟的认证回调。修复前，连续版本、认证期间新增拒绝和分叉继续写入三个用例均可复现故障。

| 场景 | 修复后的验收条件 |
| --- | --- |
| 本机已签名写入尚未提交策略，云端已发布后继版本 | 逐版计算生效策略。加入拒绝组再移出时继续拒绝，只生成一项放宽待办，重复投递不替换待办 |
| 规则编辑期间收到同步变化 | 创建单密钥或精确例外时复核原生效策略，删除时复核将恢复的继承策略。拒绝过期编辑，允许无关密钥继续提交 |
| 分叉后有一方继续更新 | 保留两条分支，按父摘要推进对应分支。旧版本不能覆盖新分支，依赖争议成员的请求保持受限。重新发布引用两个最新版本。首次检查点缺失时也保留无法证明已合并的本机写入 |
| 分组成员暂不可用 | 显示完整指纹与标识。可保留已有引用或明确移除。仅可沿用已签名父版本的完整引用，禁止借此添加新成员、更换指纹或上传硬件密钥 |
| 硬件密钥确认删除 | 清理该密钥的成员引用、待办、基线及保留限制，不影响其他密钥。暂时不可用时只撤销当前授权 |

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'review[A-Z]|adjacentWrongParentAndUnacknowledgedJump'
```

复审新增 5 项测试，并扩展已有的分叉与跳版用例。SwiftPM 子包和 Xcode `PackageTests` 各通过 160 项，根包另通过 34 项，覆盖有重叠。开发签名版用内存库通过 22 个离屏场景、6 次系统 SSH 登录和 22 份 P-384 签名验证。组编辑画面 `view-20.png` 包含只在模拟远端存在的成员，已核对默认勾选、完整指纹和标识。普通 Debug 主程序与内嵌 Agent 均通过严格签名校验，未在 Agent 主文件或调试动态库中发现专用测试入口。

### P5 再次复审

本轮先在隔离存储复现了跨密钥保存过期、同批交付被误取消、部分确认后遗漏退组原因三项问题。下面的专项测试还覆盖审批时长的显示。

| 场景 | 核对结果 |
| --- | --- |
| 当前密钥有单独例外，审批时记住「全部密钥」，此时另一把密钥移出允许组 | 保留本次已批准的签名，拒绝过期的规则保存。另一把密钥继续执行新生效的拒绝规则，不生成新的计时授权 |
| 同批两条请求，首条交付后组内另一把硬件密钥被删除 | 立即取消过期保存、释放等待者。第二条请求仍按原精确范围复核后交付。迟到的保存认证不能写入规则 |
| 同一密钥的两款应用先后有权限放宽，第二款曾加入再移出拒绝组 | 确认第一项并重新加载后，第二项仍显示移出的拒绝组，保持拒绝直到用户确认 |
| 保存的时长、本机上限和临时选择不同 | 本机保留 5 分钟时仍标明原规则的 30 分钟。简化审批把 15 分钟临时缩短为 5 分钟时，匹配规则仍显示 15 分钟 |

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'rememberedBroadRule|changedGroupDuringSave|overlappingReviews|approvalShowsRetained|simpleAndFullReview'
```

上述 5 项专项回归全部通过。SwiftPM 子包和 Xcode `PackageTests` 各通过 167 项，根包通过 34 项，测试有重叠。开发签名版使用内存库验证了 23 个离屏场景、6 次本机私有管道 SSH 登录和 22 份 P-384 签名。新增的 `.noindex/artifacts/mac-ui/view-22.png` 已核对原规则 30 分钟、本机保留限制 5 分钟及本次授权 5 分钟。恢复普通 Debug 构建后，主程序及内嵌 Agent 通过严格签名校验，Agent 可执行文件与调试动态库均未检出专用测试入口。

### 提交 `b0167e4` 后的并发和分组复审

以下四项在修改前均能用隔离测试复现。

| 情况 | 修复后的行为 |
| --- | --- |
| 同一精确目标恢复解锁时，后续两个请求加入，首个连接断开 | 三个请求共用一次解锁。剩余请求可继续，用户取消则结束本轮恢复。授权截止时间不变。「仅本次」仍在认证开始时冻结批次 |
| 两批请求期限相同，第二批短暂加入一条更早到期的请求 | 短期限请求退出后，按仍在等待的请求到达顺序恢复排队 |
| 先选 15 分钟，再选 5 分钟，签名响应逆序交付 | 5 分钟签名交付成功后，迟到的 15 分钟响应不会覆盖偏好。若 5 分钟签名交付失败，15 分钟签名成功后仍可更新偏好 |
| 本机合并分叉后，另一台 Mac 在本机策略落盘前写入后继版本 | 识别合并快照的两个父版本。先应用合并时的拒绝，再为后继版本的放宽生成一项待办。重复投递保留原待办 |

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'interactiveRecoverySharesLaterWaiters|equalDeadlinesFollowArrival|lastSuccessfulChoiceWins|recoveredMergeAppliesBothParents'
```

四项专项回归均通过。SwiftPM 子包与 Xcode `PackageTests` 各通过 171 项，根包通过 34 项，覆盖有重叠。开发签名版用内存库验证了首个调用方断开后原密码输入仍有效，恢复只认证一次且保留到期时间。23 个离屏场景、6 次本机私有管道 SSH 登录和 22 份 P-384 签名验证通过。恢复普通 Debug 构建后，主程序与内嵌 Agent 均通过严格签名校验，Agent 可执行文件及调试动态库均未检出专用测试入口。

全量回归后，为 `gitApprovalCollectionWindows` 增加签名请求到达间隔、首批冻结时间和每批数量记录。Xcode 单项复跑通过。SwiftPM 单独复跑三轮，每轮同时启动三条 Git 签名时，40 和 50 毫秒窗口均分为两批，60 毫秒均合为一批。50 毫秒组的末条请求分别在 57.7、53.3、52.8 毫秒到达，均晚于该轮首批冻结时间。三轮 36 个提交均通过验签。结合前面 P4 的样本，暂时保留 50 毫秒默认值。实际合并次数受进程调度和请求进入审批队列时间影响。

### 保存交接、时长偏好与分组冲突复审

下列四项均在上一轮修复后的工作区用隔离测试复现。测试分别控制认证、响应交付和策略提交的顺序。

| 场景 | 修复前 | 修复后 |
| --- | --- | --- |
| 批准「全部密钥」并立即保存，另一目标已排队、尚未恢复执行 | 保存提交误取消另一目标 | 另一目标按新规则独立认证，保留原请求期限。此时点「全部拒绝」仍能取消它 |
| 签名已经交付，独立保存认证尚未入队时点「全部拒绝」 | 仍触发保存认证，认证通过后写入规则 | 保留已交付的签名，提示规则未保存，不再发起认证或建立计时授权 |
| 同一临时授权的后到请求先交付，最初的连接断开 | 漏记明确选择的时长 | 首次成功交付记录一次时长，后续复用不再更新 |
| 已打开审批，两端仅改同一组的组名，组内本机硬件密钥不变 | 冲突组仍能在原面板中选择 | 冲突时移除该组并使旧按钮失效，合并后恢复选项，保留原截止时间 |

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'openApprovalRefreshes|immediateSaveRematches|laterDeliveryCanCommit|rejectAllIncludesSave'
```

四项专项测试连续复跑五轮全部通过。SwiftPM 子包和 Xcode `PackageTests` 各通过 175 项，根包通过 34 项，覆盖有重叠。开发签名版以内存测试库完成 23 个离屏场景、6 次私有管道 SSH 登录和 22 份 P-384 签名验证。恢复普通 Debug 构建后，主程序与内嵌 Agent 均通过严格签名校验，内嵌 Agent 的主文件与调试动态库均未检出专用测试入口。

### 审批面板刷新与退组原因复审

下列三个问题均先用隔离测试复现。组成员变化的两个审批测试使用内存中的本机密钥引用，退组测试使用内存库写入的签名分组快照。

| 场景 | 修复前 | 修复后 |
| --- | --- | --- |
| 简化审批期间移除同组另一把密钥，当前规则不变 | 审批面板重建，原选择失效 | 保留原面板和临时选择，按用户选定的 5 分钟授权 |
| 两批请求截止时间相同，第一批可保存的组成员发生变化 | 刷新时第二批排到前面，直接认证可能提前启动 | 在原位置更换面板和规则快照，保留同批两个调用方及截止时间，旧按钮失效。按新成员保存后，后一批独立认证 |
| 从限制为 5 分钟的组退出，待确认期间删除原组规则，给另一已退出的组新增规则，再修改兜底时长 | 待办把退组原因指向后来配置的组 | 重新加载后仍显示原组，保留 5 分钟限制，旧确认失效，确认新待办后才放宽到 15 分钟 |

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'simpleApprovalSurvives|refreshedGroupApproval|reviewKeepsDepartureReason|openApprovalRefreshes|overlappingReviewsKeep|reorderCrossGroupMove'
```

新增 3 项专项测试连续复跑 5 轮通过。SwiftPM 子包和 Xcode `PackageTests` 各通过 178 项，根包通过 34 项，覆盖有重叠。开发签名版用内存库完成 23 个离屏场景、6 次本机私有管道 SSH 登录和 22 份 P-384 签名验证。普通 Debug 构建已恢复，主程序与内嵌 Agent 均通过严格签名校验，内嵌 Agent 的可执行文件和调试动态库均未检出专用测试入口。

### 提交 `f56bd74` 后的凭据恢复复审

| 场景 | 修复前 | 修复后 |
| --- | --- | --- |
| 两个请求共用一份已生效的授权，密钥提供方分别报告凭据失效且尚未签名 | 第二个回调在恢复期间或成功后到达，第二个请求均失败 | 同一轮只认证一次。两个请求各重试一次，原授权截止时间不变 |
| 同一批两个请求在恢复中到期，后面还有可直接认证的请求 | 后排请求先启动认证 | 定时检查或恢复回调发现到期时，原批次就地转为新审批，保留请求期限和队列顺序，丢弃旧恢复结果 |

并发测试通过 `Agent.handle` 和可控制回调顺序的测试存储执行。交互与非交互路径各覆盖恢复中、恢复后、用户取消、取消后新请求独立解锁及主动撤销五种情况。取消后重新解锁的场景在第一版修复中仍会重试旧请求，现已限定到同一轮恢复。只有提供方明确报告签名尚未开始时才允许重试，签名错误和交付失败继续沿用原处理流程。

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages" \
  --filter 'concurrentProviderExpiry|expiredRecoveryKeepsPriority|reauthenticationOnExpiry|interactiveRecoveryShares|retryOnlyWhenProvider|expiresDuringRecovery'
```

新增的 2 项参数化测试覆盖 12 组场景，连续复跑 5 轮均通过。SwiftPM 子包和 Xcode `PackageTests` 各通过 180 项，根包通过 34 项，三者覆盖有重叠。开发签名版使用内存测试库完成 23 个离屏场景、6 次本机私有管道 SSH 登录和 22 份 P-384 签名验证。已恢复普通 Debug 构建，主程序与内嵌 Agent 均通过严格签名校验，Agent 可执行文件和调试动态库均未检出 `--signed-checks` 参数。

### 提交 `f56bd74` 后的 OpenSSH 兼容性与应用授权复审

| 检查项 | 回归方法与判定 |
| --- | --- |
| Unix 套接字 | 用真实 `AF_UNIX` 流套接字填满写缓冲。签名必须立即交付或关闭连接。身份列表可分段写入，整帧超时 1 秒。逐项比对 160 把 P-384 公钥及注释，并验证 262,148 字节边界帧。 |
| 会话绑定 | 用 Security 和 CryptoKit 生成 RSA SHA-256、RSA SHA-512、P-521 签名，经过请求序列化再交给 Agent。篡改、重复绑定和 RSA SHA-1 均拒绝，未知主机算法单独提示且不能复用授权。 |
| 规则变更 | 修复前管理端新增允许规则会丢失等待批次，分组同步拒绝会返回取消。现在直接认证与快速确认都保留成员、顺序和原截止时间。等待中的拒绝记录为策略拒绝，已开始认证或签名的请求仍撤销。 |
| 本地化 | 113 个审批与管理词条补齐 8 种语言，另加主机算法提示。Release、Nightly 和 Oneoff 在归档后、上传前检查编译后的资源。 |
| 证书 | 用系统 `ssh-keygen` 分别以 Ed25519、RSA 和 ECDSA P-521 CA 签发 Ed25519 与 ECDSA P-384 用户证书。检查公钥、CA 编码、证书匹配、签名请求还原及单次审批限制。此处检查证书格式与密钥匹配，未将 CA 设为信任来源。 |

```bash
swift test --package-path Sources/Packages --scratch-path "$PWD/.noindex/SwiftPM-Packages"
swift test --scratch-path "$PWD/.noindex/SwiftPM"
IDEEnableNewPackagePIFBuilder=NO xcodebuild -project Sources/KCSSH.xcodeproj \
  -derivedDataPath "$PWD/.noindex/DerivedData" -scheme KCSSHMac -configuration Release \
  -destination 'generic/platform=macOS' CODE_SIGNING_ALLOWED=NO build
python3 -I Scripts/verify_localizations.py "$PWD/.noindex/DerivedData/Build/Products/Release/KCSSH.app"
```

上述四条命令均以 0 退出。最终 SwiftPM 子包通过 192 项，根包通过 36 项，覆盖有重叠。无签名 Release 主程序与 Agent 均包含 x86_64、arm64 和 arm64e。产物校验覆盖 573 个词条、6 个本地化资源包和 2 份 InfoPlist，11 种语言完整，另有 4 种语言部分支持。

额外使用开发签名版与内存测试库验证 XPC、23 个离屏界面场景、10 个进程并发审批、6 次私有管道 SSH 登录和 22 份 P-384 签名。普通 Debug 已恢复，主程序和内嵌 Agent 均通过严格签名校验，内嵌 Agent 可执行文件和调试动态库未检出 `--signed-checks`。发布工作流仅在本地核对了步骤顺序和校验脚本，未触发远端发布。

## 仍需真机验收

1. 普通签名版还需完整验收登录项注册与开机启动、菜单栏、从设置页取消设备登记、备份文件选择及保存、系统横幅和拒绝通知后的行为。
2. 两台 Mac 用同一 Apple 账户和独立本机授权测试。检查首机创建、次机密码解锁、错误密码、设备封装互不可用、硬件验证及取消、改密、断网和删除传播。
3. 在外部授权测试服务器上复核 ChatGPT 和 Terminal 的真实用户环境、主机密钥及登录流程。验证锁屏、睡眠、用户切换和撤销期间没有待交付签名。仅凭成功通知次数无法判定系统认证次数。
4. P5 的菜单栏角标、从 Finder 选择真实第三方应用、Touch ID 批量确认、硬件分组和跨 Mac 同步仍需交互验收。检查同名不同签名、缺少团队标识、用户取消及认证时收到更严格的同步变更。
