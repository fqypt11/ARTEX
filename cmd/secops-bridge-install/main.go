// secops-bridge-install updates one existing local MCP connection with its
// backend-only bridge credential. It never prints a credential.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func main() {
	runtime := flag.String("runtime", "", "secops-mcp protected runtime directory")
	name := flag.String("name", "secops", "existing local MCP connection name")
	flag.Parse()
	if *runtime == "" {
		fatal("runtime directory required")
	}
	key, err := os.ReadFile(filepath.Join(*runtime, "access-key.txt"))
	if err != nil {
		fatal("cannot read local MCP credential")
	}
	bridge, err := os.ReadFile(filepath.Join(*runtime, "bridge-key.txt"))
	if err != nil {
		fatal("cannot read local bridge credential")
	}
	if len(strings.TrimSpace(string(key))) < 32 || len(strings.TrimSpace(string(bridge))) < 32 {
		fatal("invalid local credentials")
	}
	var cfg struct {
		Port int `json:"port"`
	}
	raw, err := os.ReadFile(filepath.Join(*runtime, "config.json"))
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Port < 1024 {
		fatal("invalid local runtime config")
	}
	dsn, _, err := db.DSN()
	if err != nil {
		fatal("database configuration unavailable")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		fatal("database unavailable")
	}
	defer pg.Close()
	servers, err := pg.ListMCP()
	if err != nil {
		fatal("cannot read MCP connections")
	}
	var match *db.MCPServer
	for _, server := range servers {
		if server.Name == *name {
			if match != nil {
				fatal("MCP connection name is ambiguous")
			}
			match = server
		}
	}
	if match == nil || !match.Enabled || match.Transport != "http" || match.URL != fmt.Sprintf("http://127.0.0.1:%d/mcp", cfg.Port) {
		fatal("existing MCP does not match the local runtime")
	}
	headers := map[string]string{}
	if len(match.Env) > 0 && json.Unmarshal(match.Env, &headers) != nil {
		fatal("invalid MCP headers")
	}
	headers["Authorization"] = "Bearer " + strings.TrimSpace(string(key))
	headers["X-Secops-Bridge-Key"] = strings.TrimSpace(string(bridge))
	match.Env, _ = json.Marshal(headers)
	if _, err = pg.SaveMCP(match); err != nil {
		fatal("cannot update local MCP connection")
	}
	fmt.Printf("Updated local SRC bridge headers for MCP #%d (%s); credentials were not printed.\n", match.ID, match.Name)
}
func fatal(message string) { fmt.Fprintln(os.Stderr, message); os.Exit(1) }
