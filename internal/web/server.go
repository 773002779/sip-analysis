package web

import (
	"io/fs"
	"net/http"

	"siptrace/internal/store"
	webassets "siptrace/web"
)

// New 构建 HTTP 服务（M2: 叠加 WS 与 /metrics）。
func New(st *store.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/calls", handleListCalls(st))
	mux.HandleFunc("GET /api/calls/{callID}", handleCallDetail(st))
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})
	sub, _ := fs.Sub(webassets.DistFS, "dist")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	return mux
}
