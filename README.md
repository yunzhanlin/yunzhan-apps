# 云栈应用仓库

供云栈面板按需拉取应用目录、应用包及签名文件。

## 主题市场

从面板 1.1.beta.20261212 开始，完整主机管理员可在「软件商店 → 主题市场」安装云栈·清雅 1.0.0。主题使用独立的 [签名目录](dist/themes/themes-v1.json)，旧版应用目录和应用签名保持独立。安装后在「面板设置 → 主题与显示」切换外观。清雅的界面渲染依赖面板主题 API 1。

使用 Node.js 22 以上运行 `npm run theme -- verify dist/themes signatures/themes-v1.pub.pem 1.0.0` 即可校验资产、目录与签名。资源限制见 [清单规范](schema/theme.schema.json)。

## 应用目录

`dist/catalog-v1.json` 为应用目录，`dist/apps/` 保存版本化应用包，`signatures/` 保存目录签名与公钥。面板验证 Ed25519 签名和 SHA-256 后安装。

面板适配 Debian 12/13、Ubuntu 22.04/24.04/26.04，以及 x86_64、ARM64。商店会判断本机兼容性；具体应用以签名清单中的系统与架构限制为准。

12 个停止维护的 PHP 版本仅用于 x86_64 隔离兼容环境，不在 ARM64 上强制模拟运行。
