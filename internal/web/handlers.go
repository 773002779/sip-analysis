package web

import (
	"encoding/json"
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
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, calls)
	}
}

func handleCallDetail(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callID := r.PathValue("callID")
		c, msgs, err := st.CallDetail(callID)
		if err != nil {
			http.Error(w, "通话不存在", http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]any{"call": c, "msgs": msgs})
	}
}
