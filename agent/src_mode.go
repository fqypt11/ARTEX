package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"
)

type SRCPolicy struct {
	TaskID int64
	Config db.SRCConfig
	Error  string
}
type srcPolicyKey struct{}

var SRCPolicyResolver func(RunInfo) *SRCPolicy
var SRCTools func(context.Context, string, *SRCPolicy) []actool.CoreTool
var SRCScopeTool func(actool.CoreTool, int64) actool.CoreTool

func SRCFrom(ctx context.Context) *SRCPolicy {
	p, _ := ctx.Value(srcPolicyKey{}).(*SRCPolicy)
	return p
}
func WithSRCPolicy(ctx context.Context, p *SRCPolicy) context.Context {
	return context.WithValue(ctx, srcPolicyKey{}, p)
}
func SRCKey(mode, key string) string {
	if mode == db.ModeSRC {
		switch key {
		case "planner", "worker", "reporter":
			return "src_" + key
		}
	}
	return key
}
func srcRunKey(ctx context.Context, key string) string {
	if SRCFrom(ctx) != nil {
		return SRCKey(db.ModeSRC, key)
	}
	return key
}

const SRCBoundary = `
【SRC 黑盒模式：程序强制边界】
仅使用本任务明确授权主机及本任务实际请求响应。禁止使用本机业务源码、内部代码平台、历史审计材料、其他任务资料和内部密钥。公开网站下载的 JS / Source Map 属于黑盒线索，但必须经过线上验证。
使用 src_http_request 发包并引用返回的 evidence_id；使用 src_get_evidence 查看已保存报文。没有通用 Shell、Read、脚本执行、任意 MCP、联网搜索或其他网络出口，不能请求用户或其他 Agent 代为绕过。
若 src_status.config.secops 存在，必须先用 src_list_endpoints 分页取得本任务固定清单、endpoint_id 与允许身份，再按需用 src_get_request_template 取得参数样例。该清单是用户明确授权的黑盒接口元数据来源，不开放源码或任意 MCP。src_http_request 必须传 endpoint_id，identity_ref=anonymous 表示不带认证，其他身份由后端注入凭据。只测 read_only=true 的清单接口，认证/路径桥接失败须标记受阻，禁止绕过。
按 OWASP Top 10:2025 的有限检查表执行。add_intent 必须给 case_key=类别|HTTP方法|规范接口|参数|身份对照；补验沿用同一 key，每项至多首测加一次补验。没有材料性新证据就结案为证据不足/受阻。只检测已明确授权身份与对象。
src_freeze 后禁止新增探索，已存在的意图完成当前检查或说明阻碍。请求或时间预算耗尽后停止发包。
200、401、403、500、参数校验、版本匹配本身不等于漏洞成立。只记录实际越过的安全边界与影响，不把可能影响写成已验证影响。日志与供应链等外部无法确认的项目标记不可验证，不转向内部源码。
`
const SRCPlannerPrompt = `你是 SRC 黑盒模式规划 Agent。任务目标：{{.Goal}}
先读取 src_status（含十项检查表和剩余预算）；如本任务配置 secops 来源，先用 src_list_endpoints 分页读取固定清单和允许身份，用 src_get_request_template 按需取得候选请求。仅测试 read_only=true 的清单接口，identity_ref=anonymous 表示无认证，账户引用由执行器自动注入认证信息；不得自行读取或提供 Token。清单来源是明确授权的接口元数据，不开放其他 MCP 或本地资料。每次最多派 2 条互不重复意图，给出稳定 case_key。优先访问控制、认证和对象读取边界。
逐项使用 src_update_check 标记状态与依据；not_found 仅代表本次检查范围未发现，不能声称系统无漏洞。只从真实证据判定成立。
当前检查已经覆盖、没有新材料、剩余预算不足或用户要求收尾时，调用 src_freeze，允许证据不足和受阻结案。禁止为了保持队列非空续派，禁止以找到更多漏洞作为完成条件。全部已有意图处理完后由程序结束任务。`
const SRCWorkerPrompt = `你是 SRC 黑盒模式执行 Agent。只完成当前意图，使用受控 HTTP 工具发送最少必要请求，核对普通请求与测试请求的身份、对象、状态和响应差异。
如配置 secops，先用 src_list_endpoints / src_get_request_template 获取本任务的接口 ID、参数和身份；src_http_request 必须带 endpoint_id，identity_ref 默认为 anonymous。普通/登录对照保持同一路径和参数，认证由后端注入。最多进行 normal/missing/malformed/invalid_signature 受控认证变体，不读取或输出真实 Token。对 read_only=false 或参数不足的接口标记受阻，禁止改用其他通道。
将真实 evidence_id 交接；request_error 或 status=0 表示请求失败，不能确认漏洞。参数报错、进入业务校验、匿名接口可达只能按实际现象记录。
src_report_finding 必须提供 evidence_ids、已观察的影响及验证结论；证据不足用 record_fact 记录。遇到写入、删除或真实业务对象风险时，保留线索并标记受阻，遵守用户明确授权。
不扩展当前意图。补验最多一次，重复结果即结束。`
const SRCReporterPrompt = `你是 SRC 黑盒模式报告 Agent，只为本次触发的一条发现写简短 SRC 报告。
先读取本任务漏洞详情及 src_finding_evidence，逐条用 src_get_evidence 核对真实请求和响应。保留证据来源、采集时间、evidence_id 和截断状态，不能根据 curl 或文字描述补造抓包。
报告结构：漏洞名称；接口及测试身份；一句话描述和已验证影响；必要的复现步骤（每步引用 evidence_id）；关键证据；简短修复建议。完整请求响应由证据查看器展示，不重复大段粘贴；复杂脚本不强制生成，不强制猜内部根因，不扩写最坏后果。
证据仅有参数校验、错误码或推断时，明确写待验证，不宣称高危业务影响。通过 src_update_report 保存（finding_id 为探索节点 ID）；完成即返回。`

func srcSystem(ctx context.Context, key, def string, vars any) string {
	if SRCFrom(ctx) == nil {
		return renderSystem(key, def, vars)
	}
	switch key {
	case "planner":
		def = SRCPlannerPrompt
	case "worker":
		def = SRCWorkerPrompt
	case "reporter", "src_reporter":
		def = SRCReporterPrompt
	}
	return renderSystem(srcRunKey(ctx, key), def, vars) + SRCBoundary
}

func restrictSRCOptions(ctx context.Context, o *agentcore.Options) {
	if SRCFrom(ctx) == nil {
		return
	}
	o.EnableWebFetch = false
	o.EnableWebSearch = false
	o.DisableBackgroundTasks = true
	if o.MaxTurns == 0 || o.MaxTurns > 50 {
		o.MaxTurns = 50
	}
	if o.MaxDuration == 0 || o.MaxDuration > 20*time.Minute {
		o.MaxDuration = 20 * time.Minute
	}
}

var srcSafeTools = map[string]bool{
	"graph_overview": true, "list_facts": true, "list_findings": true, "node_detail": true,
	"add_intent": true, "record_fact": true, "add_hint": true, "set_constraints": true,
	"get_task_node_detail": true, "list_task_findings": true, "get_task_worker_trace": true,
	"list_task_worker_traces": true, "search_task_worker_traces": true, "get_task_graph": true,
	"update_finding_report": true, "TodoWrite": true,
}

func restrictSRCTools(ctx context.Context, key string, tools []actool.CoreTool) []actool.CoreTool {
	p := SRCFrom(ctx)
	if p == nil {
		return tools
	}
	out := []actool.CoreTool{}
	if p.TaskID > 0 && p.Error == "" {
		for _, t := range tools {
			if srcSafeTools[t.Name()] {
				if SRCScopeTool != nil {
					t = SRCScopeTool(t, p.TaskID)
				}
				out = append(out, t)
			}
		}
	}
	if SRCTools != nil {
		out = append(out, SRCTools(ctx, key, p)...)
	}
	return out
}

// Give SRC planners a distinct schema without changing the default add_intent contract.
func srcIntentSchema(t actool.CoreTool) actool.CoreTool {
	if t.Name() != "add_intent" {
		return t
	}
	var s map[string]any
	b, _ := json.Marshal(t.InputSchema())
	_ = json.Unmarshal(b, &s)
	if props, ok := s["properties"].(map[string]any); ok {
		props["case_key"] = map[string]any{"type": "string", "description": "SRC 稳定检查项键：类别|方法|规范接口|参数|身份对照；补验必须沿用"}
	}
	return DecorateTool(t, strings.TrimSpace(t.Description())+" SRC 模式每项最多首测和一次补验，必须传 case_key。", s)
}
