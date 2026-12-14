package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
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

// hopsOfParts 汇总信令/媒体腿/RTP 流中出现过的 hop，去重后升序返回。
// 无 hop 时返回空切片而非 nil，保证 JSON 为 [] 而不是 null。
func hopsOfParts(msgs []store.MsgRow, legs []store.LegRow, streams []store.StreamRow) []string {
	out := make([]string, 0, len(msgs)+len(legs)+len(streams))
	seen := make(map[string]bool, len(out))
	add := func(h string) {
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range msgs {
		add(m.Hop)
	}
	for _, l := range legs {
		add(l.Hop)
	}
	for _, s := range streams {
		add(s.Hop)
	}
	sort.Strings(out)
	return out
}

// handleCallDetail 返回通话详情 JSON：{call, msgs, legs, streams, findings, hops}
// （store.CallFull + hopsOfParts）。404/500 语义与 M1 一致：CallFull 对不存在的
// 通话经 CallDetail 返回 sql.ErrNoRows → 404。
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
			"hops": hopsOfParts(msgs, legs, streams),
		})
	}
}
