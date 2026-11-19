package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSRCModeToolBoundaryAndDefaults(t *testing.T) {
	base := actool.DefaultTools()
	if got := restrictSRCTools(context.Background(), "worker", base); len(got) != len(base) {
		t.Fatal("default tools changed")
	}
	ctx := WithSRCPolicy(context.Background(), &SRCPolicy{TaskID: 1})
	got := restrictSRCTools(ctx, "src_worker", base)
	for _, tool := range got {
		if tool.Name() == "Bash" || tool.Name() == "Read" || tool.Name() == "Write" || strings.HasPrefix(tool.Name(), "mcp__") {
			t.Fatal("unsafe SRC tool", tool.Name())
		}
	}
	opts := agentcore.Options{EnableWebFetch: true, EnableWebSearch: true}
	restrictSRCOptions(ctx, &opts)
	if opts.EnableWebFetch || opts.EnableWebSearch || !opts.DisableBackgroundTasks {
		t.Fatal("SDK network/process escape")
	}
	if SRCKey(db.ModeDefault, "worker") != "worker" || SRCKey(db.ModeSRC, "worker") != "src_worker" {
		t.Fatal("bad key routing")
	}
}

func TestSRCModePromptIsolation(t *testing.T) {
	old := PromptOverride
	t.Cleanup(func() { PromptOverride = old })
	PromptOverride = func(key string) (string, bool) {
		if key == "planner" {
			return "UNCHANGED DEFAULT", true
		}
		if key == "src_planner" {
			return "SRC {{.Goal}}", true
		}
		return "", false
	}
	if got := srcSystem(context.Background(), "planner", "fallback", PlannerVars{Goal: "test"}); got != "UNCHANGED DEFAULT" {
		t.Fatal(got)
	}
	ctx := WithSRCPolicy(context.Background(), &SRCPolicy{TaskID: 1})
	if got := srcSystem(ctx, "planner", "fallback", PlannerVars{Goal: "test"}); !strings.Contains(got, "SRC test") || strings.Contains(got, "UNCHANGED DEFAULT") || !strings.Contains(got, "程序强制边界") {
		t.Fatal(got)
	}
}
