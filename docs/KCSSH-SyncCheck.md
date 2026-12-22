# Mac 与 iPhone 的隔离同步验证

打开 [Sources/KCSSH.xcodeproj](../Sources/KCSSH.xcodeproj)，选择 `SyncCheck` 方案和 Mac 或 iPhone 运行目标。该工具仅用于 Debug 验证。它在两端使用相同的开发签名团队、独立的 `$(SECRETIVE_BASE_BUNDLE_ID).SyncCheck` 应用标识和自身的钥匙串访问组。Mac 上的配套程序也来自该工程，不需要启动正式的 KCSSH Agent。

每轮使用独立的 UUID、测试库和新生成的 Ed25519 密钥。测试密码是公开的测试值，不能把测试公钥用于登录。验证程序不会读取正式 Agent 的库、设备封装、授权策略或 SSH 配置。同步标志与访问组的要求见 [Apple 对 kSecAttrSynchronizable 的说明](https://developer.apple.com/documentation/security/ksecattrsynchronizable)。

## 真机操作

1. 两台设备使用同一 Apple 账户，打开 iCloud 密码与钥匙串同步。用 USB 连接并解锁 iPhone，信任 Mac，开启开发者模式。自动化使用 Xcode、`idevice_id`、`ideviceinfo` 和 `ios-deploy`。
2. 从仓库根目录执行下列命令。脚本默认只选名为 `IPM16` 的 USB 真机，启动时会显示实际设备名。可以设置 `KCSSH_DEVICE_NAME` 切换设备，例如 `KCSSH_DEVICE_NAME=Duo1 Scripts/verify_ios_sync.zsh test`。多台设备同名时必须指定 `KCSSH_DEVICE_UDID`，它优先于设备名。首次签名缺少描述文件时，可在 Xcode 的 SyncCheck 工程中给两个平台选择同一个开发团队并启用自动签名。
3. 如果 CoreDevice 无法启动应用，在 iPhone 点开 **KCSSH Sync** 并保持前台。手机端自动读取本轮编号。每个同步阶段最多等待 5 分钟。开始前请确保上一轮已结束，避免覆盖尚未领取的任务。

```bash
# 首次构建、安装并测试
Scripts/verify_ios_sync.zsh test

# 已安装时直接开始新一轮
Scripts/verify_ios_sync.zsh run
```

| 命令参数 | 用途 |
| --- | --- |
| `build` | 构建两端，并检查代码签名和访问组 |
| `install` | 构建并安装到指定手机，不启动测试 |
| `status` | 读取手机最近回执，核对 UUID，空输出表示没有回执 |
| `resume` | 手机已收到编号，但 Mac 尚未创建测试库时，继续上一轮 |
| `clean <UUID>` | 让手机清理本机测试记录，收到 `CLEANED` 后清理 Mac 上该轮本机和同步测试记录 |
| `local` | 在 Mac 上用两套本机记录，共享同一批测试同步项。只能验证流程，不能测量 iCloud 传输 |

也可直接运行两端 App，在 Mac 点“新建并开始”，把编号粘贴到 iPhone 并点“加入验证”。手动模式无需 USB。同步延迟按每个阶段的本地等待时长估算，包含轮询间隔和对端处理时间。

## 判断结果

USB 只传入轮次编号和操作类型，读回进度状态。以下数据通过 VaultKit 的系统钥匙串读写。只有真实双端完成所有步骤，且 iPhone 返回对应轮次的 `DONE`，才算完整通过。

1. Mac 创建临时库、密钥和签名分组。iPhone 等待库头、密钥、分组元数据和分组快照，检查本机记录为空、密钥默认未启用。
2. iPhone 用测试密码解锁，在本机启用密钥，签署绑定本轮 UUID 和库头摘要的消息。签名作为加密分组名同步回 Mac。Mac 验证分组版本和 Ed25519 签名。
3. Mac 更换库密码。iPhone 验证旧密码失效、新库头未确认时禁止签名，随后用新密码解锁并再次签名。Mac 再次验签。
4. Mac 删除密钥。iPhone 等待删除标记和密钥移除，检查拒签，再同步空分组确认。iPhone 清理本机测试记录，Mac 收到确认后清理本轮其余记录。清理命令成功不能证明云端已即时完成删除传播。

失败时保留轮次编号用于排查和定向清理。日志在 `.noindex/logs/sync-*.log`，各设备的最近轮次分别保存在 `.noindex/tmp/sync-check/<UDID>/run`。手机界面的“本端已完成”只说明手机端流程结束，需在 Mac 确认最终回执。

### 排查超时

- 先检查脚本打印的设备名和轮次。换手机或升级验证 App 后先执行 `test`，后续用 `run`。运行 `status` 时使用和测试相同的设备选择参数。
- 如果未收到本轮回执，检查 `.noindex/logs/sync-launch.log`，解锁手机并让 KCSSH Sync 保持前台。手机已领取任务、Mac 还没发布测试库时可用 `resume`。自动化会自行加入，无需再点“加入验证”。
- 如果已发布测试库，查看 `.noindex/logs/sync-device.log` 的当前阶段，并与同一 UUID 的手机回执对照。两端都在等待时，检查两端网络、Apple 账户和 iCloud 钥匙串同步开关。已完成或已清理的轮次不能复用，使用 `run` 生成新编号。

此测试覆盖独立验证应用中的 VaultKit 数据互通，不覆盖正式 Agent 的签名权限、跨 Mac 应用授权、真实生物认证、合盖睡眠与唤醒撤销。这些仍需按[真机验收清单](KCSSHAgent-Verification.md#仍需真机验收)验证。
