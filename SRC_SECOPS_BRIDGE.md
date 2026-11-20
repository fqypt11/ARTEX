# secops 清单与 SRC 受控执行桥接

创建任务时选择 SRC 模式，在“接口与认证来源”选择已配置的 secops MCP，再查询、选择 test 微服务。
填写授权主机、描述、目标与有限预算，创建任务。后端会先导入固定清单并验证桥接；失败时不创建可运行任务。

本地默认连接：secops MCP `http://127.0.0.1:8010/mcp`；请求模拟器 `http://127.0.0.1:5207`。
此版本只接受已配置的本机 HTTP MCP 作为桥接来源，业务目标固定为用户授权且清单限定的 HTTPS test 环境。

## 职责

- secops：固定接口/参数/账户快照，验证账号与来源版本，准备正常匿名客户端头或登录认证头；不代替 SRC 发送业务请求。
- ARTEX：保存本任务清单，限制 origin、路径、接口、方法和只读操作，注入受控认证头，发送请求并生成真实 evidence_id。
- SRC Agent：只使用 src_list_endpoints、src_get_request_template、src_http_request 等本任务工具；不获取密码、Token 或后端绑定凭据。

## 后端凭据配置

安全中心 secops-mcp 启动脚本会在受 Windows ACL 保护的 runtime/secops-mcp 创建独立 bridge-key.txt。
平台请求模拟器与 ARTEX 后端使用该凭据，普通 MCP Bearer 单独不能调用认证桥接。
在 ARTEX 目录运行安装命令，将它更新到已有 secops 连接的后端请求头：

```powershell
go run ./cmd/secops-bridge-install -runtime 'D:\0.SecurityStudy\6.安全运营平台\runtime\secops-mcp' -name secops
```

命令不回显密钥，不修改 Agent 可见性，不创建新的 MCP 访问授权。
不要把 access-key.txt、bridge-key.txt 或 artex-mcp.json 的内容放入任务描述、Git 或模型上下文。

## SRC 调用

先用 src_list_endpoints 翻页（next_offset=null 结束），取得 endpoint_id、read_only 与 identities。
仅对需要补充有效参数的接口使用 src_get_request_template。历史请求结果只是线索，不是本次实测证据。
然后发送：

```json
{
  "url": "https://api-test.sigencloud.com/score/清单中的路径",
  "method": "GET",
  "endpoint_id": "清单中该接口的标识",
  "identity_ref": "anonymous"
}
```

登录对照使用清单返回的 account_id 作为 identity_ref。认证信息在后端准备，不由 Agent 手写。
auth_variant 可选 normal、missing、malformed、invalid_signature；后三项只用于已有登录身份的有限认证对照。
只读 POST 查询应在 headers 显式填写正确 Content-Type，并提供原始 body 字符串。

## 边界与证据

- 固定单一清单，账号版本、配置或接口发生变化时拒绝继续认证准备。清单 24 小时有效，后端绑定最长 2 小时；建议任务限时不超过 60 分钟。
- source 接口包含全部端点，read_only=false 保留为阻断项，不会因为任务目标写了“全测”而自动执行。
- 匿名不调用凭据 provider，也不携带 Cookie/Authorization；登录使用指定账户的缓存/续期能力。
- 拒绝跨 origin、跨服务路径、路径穿越、清单外方法和接口、认证/路由头覆盖，不跟随重定向。
- 所有业务请求由 src_http_request 发出。先占用预算并初始化证据，连接失败、正文读取失败也保留 evidence_id 和 request_error。
- 模型读取结果与 src_get_evidence 输出脱敏；受权限保护的证据面板仍可展示真实 HTTP 报文。
- 超时/失败/截断证据不能作为完整验证依据；响应 200 或 500 本身不证明漏洞成立。
- 如桥接服务重启或绑定过期，不绕行获取凭据，应标记受阻并重新创建任务。

本功能不直接把外部 MCP 或 Shell 开放给 SRC，也不放宽旧任务的隔离边界。
