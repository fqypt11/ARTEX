# RD / SMS 会话同步

Chrome 扩展，保留 RD 会话同步，并增加 SMS → DAST 会话同步。

1. 在 `chrome://extensions/` 开启开发者模式，加载本目录（或更新已安装版本）。新增权限包括 SMS、线上 DAST 和本机 8787。
2. 登录 `https://sms.sigenergy.com/`。
3. 以管理员登录 `https://sec-dast.sigenergy.com/system/notify/`，保持一个标签页打开。
4. 打开扩展，选择「SMS → DAST」，点击「立即同步」。更新扩展后需刷新 DAST 标签页。
5. DAST 通知推送页面会显示会话、关联数量和错误，投递记录显示关闭结果。

规则为 **DAST finding 状态 fixed（已修复）→ SMS 状态关闭**。保留普通研发禁止手动修改 DAST 状态的权限。通过问题描述中的 DAST 链接关联，不凭标题关闭；歧义关联不执行。导入关联时会补发当前已修复且有状态变更事件的漏洞。

仅同步精确 SMS 域名下的 Secure、HttpOnly `sigen_system_session*` 会话 Cookie，排除 OIDC 临时状态。会话仅保存在 DAST 后端内存，最长 12 小时，退出登录后清除；不写入扩展存储、数据库或日志。扩展每分钟同步已打开的 DAST 标签页，关闭浏览器、标签页或电脑后现有后端会话持续有效直至过期。服务重启或会话过期后需重新同步。

SMS 请求仅发往固定 `https://sms.sigenergy.com`，保留 TLS 校验，禁止重定向。关闭前读取最新问题及版本，核对关联后提交最小状态变更，再读取确认结果。SMS 权限、流程校验或版本冲突会记录失败，由投递队列处理；不会跳过 SMS 权限校验。
