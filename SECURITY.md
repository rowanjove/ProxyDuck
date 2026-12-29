# 安全策略

ProxyDuck 会接触进程信息、本地代理配置、Windows 防火墙与网络驱动，因此安全问题会被优先处理。

## 支持范围

| 版本 | 安全更新 |
| --- | --- |
| 1.1.x | 支持 |
| 1.0.x | 支持 |
| SmartFlow / ProxyDock 旧版本 | 不支持，请迁移到 ProxyDuck |

## 已知的继承依赖提醒

ProxyDuck 1.1.x 基于 Tauri 1。以下两个间接依赖仍在 Cargo.lock 中，2026-12-29 已按 Windows 目标和实际调用路径在 Dependabot 中标注为 `not_used`。这两项仍需跟踪。

- [`glib::VariantStrIter` 迭代器实现不健全（GHSA-wrw7-89jp-8q8g）](https://github.com/advisories/GHSA-wrw7-89jp-8q8g)：来自 Tauri 1 的 Linux GTK 依赖分支；ProxyDuck 仅发布 Windows 版本，不会打包这条 Linux 运行时依赖。
- [`rand` 在特定自定义日志器组合下存在不健全行为（GHSA-cq8v-f236-94qc）](https://github.com/advisories/GHSA-cq8v-f236-94qc)：Tauri 1 的旧 HTML / 宏依赖仍约束 `rand 0.7.3`；可独立更新的 `rand 0.8` 已升至修复版本 `0.8.6`。

可运行 `cargo tree --locked --target x86_64-pc-windows-msvc -i glib` 验证 Windows 依赖树为空。运行 `cargo tree --locked --target x86_64-pc-windows-msvc -i rand@0.7.3 --depth 1` 可查到唯一直接使用方 `phf_generator 0.8.0`。它在编译期使用固定种子的 `SmallRng`，不走该公告涉及的线程随机数生成器和日志重入路径。CI 会检查这两个前提。新增 GTK 目标或更换依赖路径时须重新评估并视情况重开告警。

## 发布验证

正式发布要求有效的 Authenticode 签名。Actions 中的 unsigned-windows-candidate 仅验证构建、安装器与便携包一致性，不应部署到生产环境。当前可下载版本以 [Releases](https://github.com/rowanjove/ProxyDuck/releases) 为准。

## 私下报告漏洞

请使用 GitHub 仓库的 **Security → Report a vulnerability** 私密报告入口，不要创建公开 Issue。

报告中建议包含：

- 受影响版本和 Windows 版本
- 问题类型与实际影响
- 最小复现步骤或概念验证
- 你已经尝试过的缓解方式

请先移除代理用户名、密码、令牌、个人目录、真实公网地址和无关日志。维护者的目标是在 72 小时内确认收到报告，并在复现后说明处理计划。

## 威胁边界

- Core 默认只监听 `127.0.0.1`，API 请求必须携带本地随机令牌。
- Windows 上的令牌使用当前用户 DPAPI 保护。
- ProxyDuck 不提供远程控制面、账户系统或默认云同步。
- ProxiFyre、WinpkFilter 与用户安装的其他引擎属于独立第三方组件，适用各自的安全公告和许可证。
