# SuyouUnlimited — 速游VPN 无限流量插件

iOS 版速游VPN（BeesVPN 3.6.3）的 TrollFools 注入插件。

## 云端编译（无需 Mac）

本仓库已配置 GitHub Actions，推送后自动编译出 `SuyouUnlimited.dylib`。

1. 在 GitHub 新建仓库（Public 即可，Actions 免费）
2. 上传本目录所有文件到仓库根目录
3. 进入 **Actions** 标签 → 左侧 **Build SuyouUnlimited dylib** → 右侧 **Run workflow**
4. 等约 1 分钟，点进运行记录，页面底部 **Artifacts** 下载 `SuyouUnlimited-dylib.zip`
5. 解压得到 `SuyouUnlimited.dylib`，传到 iPhone

## 注入

用 **TrollFools**：

1. 打开 TrollFools，找到 **速游VPN**
2. 点注入 → 选择 `SuyouUnlimited.dylib`
3. 注入完成后重启 App

不需要重签 IPA，TrollFools 直接改已安装的 App。

## 查看日志

用 **Console** App（App Store 搜 "Console"）或 TrollFools 内置日志，
过滤关键字 `SuyouUnlimited`。

正常应看到：

```
[SuyouUnlimited] loaded in com.surfshell.proxy
[SuyouUnlimited] hook dataTaskWithRequest:completionHandler:
[SuyouUnlimited] device_id 7c51ba74-... -> 0a4f692a-...
[SuyouUnlimited] 响应已放大额度
```

## 原理

三条链路：

| 链路 | 作用 |
|---|---|
| 身份层 | 改写 `loginByDeviceId` 请求体里的 `device_id`，服务端视为新设备，每次发 512MB |
| 网络层 | 改写响应 JSON：`transfer_enable`→512TB，`u`/`d`→0，`banned`→0 |
| 模型层 | `setTransferEnable` 强制大值，`remainingTraffic` 大值，`dataExhaustion` 恒 NO |

## 已验证的逆向结论

- 主二进制 `LC_ENCRYPTION_INFO_64` cryptid = 0，已脱壳
- VPN 扩展 `TunnelExtension` 内 `loginByDeviceId` / `transfer_enable` 均 0 处，**无需注入扩展**
- iOS 端无本地流量校验函数，额度完全由服务端响应决定
- Bundle ID：`com.surfshell.proxy`

## 说明

- 只注入主 App，不改 IPA，不重签
- 若日志出现 `keychain 枚举失败` 属正常，身份层已改为不依赖 Keychain
