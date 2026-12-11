# YZPanel 网站迁移预览

Vue 3 和 TypeScript 实现的独立预览，包含站点选择、目标连接、环境预检、分阶段执行与校验，以及迁移历史。

在本目录使用 Node.js 22.12 或更新版本：

```sh
npm ci
npm run dev
```

打开终端显示的本地地址。加上 `?site=shop.example.com` 可预选单个站点。

- 直连使用模拟的 SSH 或面板 API。目标档案可分别演示成功、连接失败、磁盘不足、反代健康检查失败。示例 `shop.example.com` 会触发同名冲突。
- 离线迁移包是可以下载和重新导入的 JSON 示例清单。SHA-256 对实际下载清单计算。任务记录保存在当前浏览器。
- 远程读取、迁移、重载与回滚均为前端模拟。输入的认证信息保留在当前页面内存。预览使用示例数据，归档只包含站点清单和所选迁移项。

```sh
npm run build
npx playwright install chromium
npm run test:e2e
```
