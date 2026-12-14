package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"siptrace/internal/store"
)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func handleListCalls(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 50
		}
		calls, err := st.ListCalls(store.CallFilter{
			Limit: limit, OnlyProblem: r.URL.Query().Get("problem") == "1",
		})
		if err != nil {
			log.Printf("查询通话列表失败: %v", err)
			http.Error(w, "查询通话列表失败", http.StatusInternalServerError)
			return
		}
		writeJSON(w, calls)
	}
}

// handleCallDetail 返回通话详情五段式 JSON：{call, msgs, legs, streams, findings}
// （store.CallFull）。404/500 语义与 M1 一致：CallFull 对不存在的通话经
// CallDetail 返回 sql.ErrNoRows → 404。
func handleCallDetail(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callID := r.PathValue("callID")
		c, msgs, legs, streams, findings, err := st.CallFull(callID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "通话不存在", http.StatusNotFound)
				return
			}
			log.Printf("查询通话详情失败: %v", err)
			http.Error(w, "查询通话详情失败", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{
			"call": c, "msgs": msgs, "legs": legs,
			"streams": streams, "findings": findings,
		})
	}
}
