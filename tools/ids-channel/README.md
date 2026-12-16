# ET Open Web 规则签发

本工具只处理已签名应用声明的 et-open-web-bsd-v1 通道。签发机独立运行，面板和仓库均不保存签名私钥。

- 默认每 6 小时执行一次 `refresh.py publish`。上游改变时重新构建，内容不变满 24 小时续签。签名有效期 72 小时，按 UTC 记录。
- `check` 只检查。人工维护时可以单次运行 `renew`，它也要求上游、许可证、构建、语法和签名检查通过。
- 独立目录权限为 0700，包含脚本、syntax.yaml、从面板 cmd/rulefeed 构建的固定程序、catalog-v1.pub.pem 和专用裸仓库 mirror.git。初始化 refs/heads/verified 时必须指定已复核的远程 main 提交。私钥路径由 YZ_IDS_KEY 指定，文件仅当前账户可读。使用本机 Git 凭据，不在脚本内保存凭据。
- 依赖 macOS 系统 Python 3、Git、curl，以及 Homebrew OpenSSL 3 和 Suricata 8。只执行离线语法检查，不启动监听。运行 `python3 -B test_refresh.py` 时使用临时测试密钥。
- 从同一上游经 HTTPS 分别下载两次，比对 SHA-256 和上游 MD5。上游没有独立发行签名。归档超过 7 天、许可文件变化、规则超预算、后台签名失败或远程分支前进导致推送冲突时中止。检查签发机日志，排除异常后再执行。不可删除历史以绕过回退校验。
- 成功后核对 status.json 的 sequence、expires_at 和 commit。签发机需要联网且运行用户已登录。若长期离线，面板会拒绝过期签名；恢复后先检查远端目录与本机进度再续签。新签名只授权规则下载，运行中规则由管理员单独切换。
