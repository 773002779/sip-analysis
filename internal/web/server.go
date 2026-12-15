package web

import (
	"io/fs"
	"net/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"siptrace/internal/config"
	"siptrace/internal/store"
	webassets "siptrace/web"
)

// Options 是 Web 层的可选能力：组件清单（拓扑）、AI 手动分析回调。
// 可变参数保证现有 New(st) 调用不需要改动。
type Options struct {
	Components []config.Component
	AIEnabled  bool
	Analyze    func(callID string) error // nil = AI 未启用
}

// New 构建 HTTP 服务（M2: 叠加 /metrics；M4: 详情拓扑/根因/AI）。
func New(st *store.Store, opts ...Options) http.Handler {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/calls", handleListCalls(st))
	mux.HandleFunc("GET /api/calls/{callID}", handleCallDetail(st, o))
	mux.HandleFunc("POST /api/calls/{callID}/analyze", handleAnalyze(st, o))
	mux.HandleFunc("POST /api/calls/{callID}/feedback", handleFeedback(st))
	mux.HandleFunc("GET /api/kb", handleListKB(st))
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})
	mux.Handle("GET /metrics", promhttp.Handler())
	sub, _ := fs.Sub(webassets.DistFS, "dist")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	return mux
}
