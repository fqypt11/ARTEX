# Sigen DAST 公司 SSO 与研发角色

ARTEX 与 sec-ops 使用同一个 Keycloak OIDC 身份源。实现 Authorization Code + PKCE S256、state/nonce 校验、JWKS 验签、issuer/audience/有效期校验，以及服务端 BFF 会话。公司 SSO 的 access/refresh/ID token 不返回浏览器，也不保存在数据库。浏览器只持有 30 分钟有效的 HttpOnly、SameSite=Lax 会话 Cookie，HTTPS 自动启用 Secure；数据库只保存会话凭据的 SHA-256 摘要。

## 独立 Client 登记

sec-ops 当前使用 `https://sso-dev.sigenergy.com/realms/company-internal`。Sigen DAST 共用这个身份源，但必须单独登记以下 Public Client。不要修改或复用 sec-ops 的 `security-operations-platform` Client：两个 Web 应用拥有各自的回调和本地授权。

| 项目 | 值 |
| --- | --- |
| Client ID | `sigen-dast` |
| Client authentication | Off |
| Standard flow | On |
| PKCE | `S256` |
| Implicit flow / Direct access grants / Service accounts | Off |
| Valid Redirect URI | `https://sec-dast.sigenergy.com/api/auth/oidc/callback` |
| Scope | `openid profile email` |
| Web Origins | BFF 不需要浏览器跨域调用 Keycloak；若要求填写，仅 `https://sec-dast.sigenergy.com` |

IAM 管理员可导入 `deploy/keycloak-sigen-dast-client.json` 创建独立 Client。仅允许上面的精确回调，不使用通配符；公司账号和公司登录会话继续共用，应用角色在 Sigen DAST 中配置。

在现有 `config.json` 中加入以下 `sso` 对象（保留原数据库配置）：

```json
{
  "sso": {
    "enabled": true,
    "issuer": "https://sso-dev.sigenergy.com/realms/company-internal",
    "client_id": "sigen-dast",
    "public_origin": "https://sec-dast.sigenergy.com",
    "admin_roles": [],
    "admin_subjects": [],
    "required_roles": []
  }
}
```

SSO 默认关闭，因此现有实例不会因更新代码而自动切换认证。配置在启动时读取。启用前需要完成独立 Client 登记，并构建新的前后端。用户统一从 `https://sec-dast.sigenergy.com/` 进入，避免混用 IP、HTTP 和其他域名导致 Cookie/回调不一致。

环境变量优先级高于配置文件：`ARTEX_SSO_ENABLED`、`ARTEX_SSO_ISSUER`、`ARTEX_SSO_CLIENT_ID`、`ARTEX_PUBLIC_ORIGIN`、`ARTEX_SSO_ADMIN_ROLES`、`ARTEX_SSO_ADMIN_SUBJECTS`、`ARTEX_SSO_REQUIRED_ROLES`。三个列表变量用逗号分隔。若登记为 Confidential Client，使用运行时 `ARTEX_SSO_CLIENT_SECRET`（client_secret_basic），禁止把 Secret 写入代码、文档或 Git。当前按用户要求与 sec-ops 使用相同 issuer；将来更换公司身份源时需分别调整两个应用的登记和配置。

## 用户与授权

身份按已验证的 `issuer + sub` 绑定，不凭邮箱/用户名认领管理员权限。首次 SSO 登录创建 `developer`，不会把首个用户设为管理员。

| 角色 | 权限 |
| --- | --- |
| `developer` | 进入研发入口，凭有效分享链接查看对应单个漏洞与复测结果、发起复测。不能浏览任务/资产/其他漏洞/系统设置，不能修改漏洞状态。复测即使判断已修复，也不自动改状态。 |
| `admin` | 访问全部页面/API、维护分享链接和用户角色。 |
| `disabled` | 停用本地账号授权，禁止创建新会话或访问业务。 |

现有 ARTEX 本地密码账号和现有有效 JWT 保留管理员权限。使用该账号进入“系统 → 用户与角色”，找到已登录过 SSO 的本人账号，设置为 `admin`；以后即可使用本人公司 SSO 管理平台。也可在 `admin_subjects` 配置当前 issuer 下本人准确的 `sub`，或在 `admin_roles` 配置经 IAM 控制且已映射进 ID Token 的 Realm Role/当前 ARTEX Client Role。默认均为空，不能按邮箱域或可编辑的显示名授予管理权。

角色优先级：本地显式设置（包括停用）高于 SSO 映射；“跟随 SSO 配置”撤销本地覆盖。修改角色立即撤销该用户所有 ARTEX SSO 会话，重新登录后生效。不能调整当前 SSO 管理员自己的角色，可用现有本地管理员账号进行调整。`required_roles` 非空时，必须在 ID Token 中拥有任意一个配置角色才能进入 ARTEX；空列表允许该 Realm 的用户登录，但仅默认授予 developer。

研发分享开启 SSO 后同时要求有效公司登录和单漏洞分享凭据。分享凭据保留在 URL fragment，通过浏览器 sessionStorage 暂存登录返回地址，**不随 OIDC 跳转发送到 Keycloak**。开发人员手工调用管理 API 同样会被后端 403 拒绝。SSO 会话的写请求同时检查固定公开 Origin 和 `X-ARTEX-CSRF`。

退出登录撤销当前 ARTEX 服务端会话，不会退出其他公司平台或清除 Keycloak 全局会话；再次点击 SSO 可能由已有公司会话自动登录。ARTEX 重启会使尚未完成的登录事务失效，已经落库且未到期的业务会话继续有效。没有自动续期或 refresh token 持久化。

## 验收

1. 现有 ARTEX 本地账号仍可进入全部页面。
2. 普通公司账号 SSO 成功，默认 developer，直接访问管理页面回到研发入口，管理 API 返回 403。
3. 有效分享链接可查看单个漏洞并发起复测，换漏洞 ID、过期/撤销的分享凭据均拒绝；复测不改处理状态。
4. 本地管理员将本人 SSO 用户设为 admin，重新登录后显示全部菜单；停用/降权会话立即失效。
5. 错误 state/浏览器绑定、nonce、签名、issuer、audience、过期令牌以及回调重放均拒绝；缺少/跨域 CSRF 的写请求拒绝。
6. 登出后原 Cookie 无法继续访问；数据库/SSO 不可用时不降级放行。
