package web

import (
	"io/fs"
	"net/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"siptrace/internal/store"
	webassets "siptrace/web"
)

// New 构建 HTTP 服务（M2: 叠加 /metrics）。健康/通话/详情端点不变，
// /metrics 暴露默认注册表的 Prometheus 输出（指标定义见 internal/metrics）。
func New(st *store.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/calls", handleListCalls(st))
	mux.HandleFunc("GET /api/calls/{callID}", handleCallDetail(st))
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})
	mux.Handle("GET /metrics", promhttp.Handler())
	sub, _ := fs.Sub(webassets.DistFS, "dist")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	return mux
}
