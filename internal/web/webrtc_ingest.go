package web

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/sip"
	"siptrace/internal/store"
)

// WebRTCIngestFunc 是 WebRTC 遥测接收接口注入的落库回调（由 cmd 层绑定 rt.IngestWebRTC）。
// captureIP 是 HTTP 链路的对端地址（上报终端的采集端 IP）。
type WebRTCIngestFunc func(agentID, project, env, captureIP string, sipRows []store.MsgRow, deltas []store.HopStreamRow, events []store.EventRow, now time.Time) error

// TenantCheckFunc 校验 (project, env) 是否已在服务端登记（M12 采集准入）；
// 由 cmd 层绑定 store.ProjectEnvExists。
type TenantCheckFunc func(project, env string) (bool, error)

type webRTCIngestReq struct {
	ClientID string `json:"clientId"` // 软电话端标识，如 webrtc-1001（作为 hop）
	Host     string `json:"host"`     // 客户端主机/浏览器信息（展示用）
	CallID   string `json:"callId"`
	From     string `json:"from"`
	To       string `json:"to"`
	// Project/Env 是 M12 起可选的租户指定：Token 未绑定固定租户（均为空）时，
	// 上报必须携带且租户须已在服务端登记；Token 已绑定固定租户时以绑定为准，
	// 忽略载荷值（防止前端伪造归属）。
	Project string `json:"project"`
	Env     string `json:"env"`
	SIP      []struct {
		TsMs int64  `json:"tsMs"`
		Dir  string `json:"dir"` // in | out
		Src  string `json:"srcIp"`
		Dst  string `json:"dstIp"`
		Raw  string `json:"raw"`
	} `json:"sip"`
	Stats *struct {
		SrcIP            string  `json:"srcIp"`
		SrcPort          int     `json:"srcPort"`
		DstIP            string  `json:"dstIp"`
		DstPort          int     `json:"dstPort"`
		SSRC             uint32  `json:"ssrc"`
		PacketsReceived  int     `json:"packetsReceived"`
		PacketsLost      int     `json:"packetsLost"`
		PacketsSent      int     `json:"packetsSent"`
		JitterMs         float64 `json:"jitterMs"`
		RTTMs            float64 `json:"rttMs"`
		AudioLevel       float64 `json:"audioLevel"`
		ConcealedSamples int64   `json:"concealedSamples"`
		ICELocalType     string  `json:"iceLocalType"`
		ICERemoteType    string  `json:"iceRemoteType"`
		ICELocalIP       string  `json:"iceLocalIp"`
		ICERemoteIP      string  `json:"iceRemoteIp"`
		MicMuted         bool    `json:"micMuted"`
		AudioDevice      string  `json:"audioDevice"`
		Codec            string  `json:"codec"`
		FirstTsMs        int64   `json:"firstTsMs"`
		LastTsMs         int64   `json:"lastTsMs"`
	} `json:"stats"`
}

func handleWebRTCOptions(cfg config.WebRTCConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !cfg.Enabled {
			http.NotFound(w, r)
			return
		}
		setWebRTCCORS(w, r, cfg)
		w.WriteHeader(http.StatusNoContent)
	}
}

// handleWebRTCIngest 接收浏览器 WebRTC 软电话轻探针上报的明文 SIP 与 getStats() 实时质量统计（M11）。
// 鉴权：Bearer Token 或 X-SIPTrace-Token（Token 可绑定固定租户；未绑定时由载荷
// project/env 指定，M12）。传输：同时兼容 application/json（fetch keepalive）
// 与 text/plain（navigator.sendBeacon）。
func handleWebRTCIngest(cfg config.WebRTCConfig, ingest WebRTCIngestFunc, limiter *AnalyzeLimiter, tenantCheck TenantCheckFunc) http.HandlerFunc {
	tokenMap := make(map[string]config.WebRTCToken, len(cfg.Tokens))
	for _, t := range cfg.Tokens {
		tokenMap[strings.TrimSpace(t.Token)] = t
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !cfg.Enabled || ingest == nil {
			http.NotFound(w, r)
			return
		}
		setWebRTCCORS(w, r, cfg)
		tok := extractWebRTCToken(r)
		binding, ok := tokenMap[tok]
		if !ok {
			adminErr(w, http.StatusUnauthorized, "WebRTC 上报 Token 无效或缺失")
			return
		}
		if limiter != nil && !limiter.Allow(clientIP(r), time.Now()) {
			adminErr(w, http.StatusTooManyRequests, "上报过于频繁，请稍后再试")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		raw, err := io.ReadAll(r.Body)
		if err != nil || len(raw) == 0 {
			adminErr(w, http.StatusBadRequest, "请求体为空或超过 1MB")
			return
		}
		var req webRTCIngestReq
		if err := json.Unmarshal(raw, &req); err != nil {
			adminErr(w, http.StatusBadRequest, "JSON 载荷非法")
			return
		}
		clientID := strings.TrimSpace(req.ClientID)
		if clientID == "" {
			clientID = "webrtc-client"
		}
		if err := config.ValidateAgentID(clientID); err != nil {
			adminErr(w, http.StatusBadRequest, "clientId 非法："+err.Error())
			return
		}
		// 租户确定（M12）：Token 已绑定固定租户时以绑定为准；未绑定时必须由
		// 上报显式携带 project/env，且租户须已登记（先建项目/环境再上报）。
		project, env := strings.TrimSpace(binding.Project), strings.TrimSpace(binding.Env)
		if project == "" || env == "" {
			project, env = strings.TrimSpace(req.Project), strings.TrimSpace(req.Env)
			if err := config.ValidateTenantName("project", project); err != nil {
				adminErr(w, http.StatusBadRequest, "该 Token 未绑定固定租户，请在上报载荷中携带合法 project："+err.Error())
				return
			}
			if err := config.ValidateTenantName("env", env); err != nil {
				adminErr(w, http.StatusBadRequest, "该 Token 未绑定固定租户，请在上报载荷中携带合法 env："+err.Error())
				return
			}
		}
		if tenantCheck == nil {
			adminErr(w, http.StatusInternalServerError, "服务端未配置租户校验")
			return
		}
		if ok, err := tenantCheck(project, env); err != nil {
			adminErr(w, http.StatusInternalServerError, "校验租户登记失败")
			return
		} else if !ok {
			adminErr(w, http.StatusForbidden,
				"项目 "+project+" / 环境 "+env+" 未在服务端登记，请先在管理台创建项目与环境后再上报")
			return
		}
		now := time.Now()
		nowMs := now.UnixMilli()

		var sipRows []store.MsgRow
		var callID = strings.TrimSpace(req.CallID)
		for _, item := range req.SIP {
			text := strings.TrimSpace(item.Raw)
			if text == "" {
				continue
			}
			m, perr := sip.Parse([]byte(text))
			if perr != nil {
				continue
			}
			if callID == "" && m.CallID != "" {
				callID = m.CallID
			}
			ts := item.TsMs
			if ts <= 0 {
				ts = nowMs
			}
			srcIP := strings.TrimSpace(item.Src)
			dstIP := strings.TrimSpace(item.Dst)
			if strings.EqualFold(item.Dir, "in") {
				if dstIP == "" && req.Stats != nil {
					dstIP = req.Stats.ICELocalIP
				}
			} else {
				if srcIP == "" && req.Stats != nil {
					srcIP = req.Stats.ICELocalIP
				}
			}
			sipRows = append(sipRows, store.MsgRow{
				CallID:    m.CallID,
				Hop:       clientID,
				SrcIP:     srcIP,
				DstIP:     dstIP,
				Ts:        ts,
				Method:    m.Method,
				Status:    m.Status,
				IsRequest: m.IsRequest,
				Raw:       m.Raw,
			})
		}

		var deltas []store.HopStreamRow
		var events []store.EventRow
		if st := req.Stats; st != nil {
			srcIP := strings.TrimSpace(st.ICELocalIP)
			if srcIP == "" {
				srcIP = strings.TrimSpace(st.SrcIP)
			}
			dstIP := strings.TrimSpace(st.ICERemoteIP)
			if dstIP == "" {
				dstIP = strings.TrimSpace(st.DstIP)
			}
			pkts := st.PacketsReceived
			if pkts == 0 {
				pkts = st.PacketsSent
			}
			if pkts > 0 || st.PacketsLost > 0 || st.RTTMs > 0 || st.MicMuted {
				ft := st.FirstTsMs
				lt := st.LastTsMs
				if ft <= 0 {
					ft = nowMs
				}
				if lt <= 0 {
					lt = nowMs
				}
				deltas = append(deltas, store.HopStreamRow{
					Hop:       clientID,
					SrcIP:     srcIP,
					DstIP:     dstIP,
					SrcPort:   st.SrcPort,
					DstPort:   st.DstPort,
					SSRC:      st.SSRC,
					Packets:   pkts,
					Lost:      st.PacketsLost,
					MaxJitter: st.JitterMs,
					AvgJitter: st.JitterMs,
					FirstTs:   ft,
					LastTs:    lt,
					Src:       store.StreamSrcWebRTC,
				})
			}
			evPayload, _ := json.Marshal(st)
			detailParts := []string{}
			if st.RTTMs > 0 {
				detailParts = append(detailParts, "RTT "+strconvFormatFloat(st.RTTMs)+"ms")
			}
			if st.JitterMs > 0 {
				detailParts = append(detailParts, "抖动 "+strconvFormatFloat(st.JitterMs)+"ms")
			}
			if st.PacketsLost > 0 {
				detailParts = append(detailParts, "丢包 "+strconv.Itoa(st.PacketsLost))
			}
			if st.ConcealedSamples > 0 {
				detailParts = append(detailParts, "PLC补包 "+strconv.FormatInt(st.ConcealedSamples, 10))
			}
			if st.MicMuted {
				detailParts = append(detailParts, "本机麦克风静音")
			}
			if st.ICELocalType != "" || st.ICERemoteType != "" {
				detailParts = append(detailParts, "ICE "+st.ICELocalType+"→"+st.ICERemoteType)
			}
			detail := strings.Join(detailParts, " · ")
			if detail == "" {
				detail = "WebRTC 遥测上报"
			}
			if callID != "" {
				events = append(events, store.EventRow{
					CallID:  callID,
					Kind:    "webrtc_telemetry",
					Ts:      nowMs,
					Detail:  detail,
					RefJSON: string(evPayload),
				})
			}
		}

		if len(sipRows) == 0 && len(deltas) == 0 && len(events) == 0 {
			adminErr(w, http.StatusBadRequest, "载荷中无有效 SIP、stats 或 callId")
			return
		}
		if err := ingest(clientID, project, env, clientIP(r), sipRows, deltas, events, now); err != nil {
			log.Printf("WebRTC 遥测入库失败（%s/%s %s）: %v", project, env, clientID, err)
			adminErr(w, http.StatusInternalServerError, "遥测入库失败")
			return
		}
		adminJSON(w, http.StatusAccepted, map[string]any{
			"ok":       true,
			"project":  project,
			"env":      env,
			"clientId": clientID,
			"accepted": len(sipRows) + len(deltas),
		})
	}
}

func setWebRTCCORS(w http.ResponseWriter, r *http.Request, cfg config.WebRTCConfig) {
	origin := r.Header.Get("Origin")
	allow := "*"
	if len(cfg.AllowedOrigins) > 0 && origin != "" {
		matched := ""
		for _, o := range cfg.AllowedOrigins {
			if o == "*" || strings.EqualFold(o, origin) {
				matched = o
				break
			}
		}
		if matched != "" {
			allow = origin
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", allow)
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-SIPTrace-Token")
	w.Header().Set("Access-Control-Max-Age", "600")
}

func extractWebRTCToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		if strings.HasPrefix(strings.ToLower(h), "bearer ") {
			return strings.TrimSpace(h[7:])
		}
	}
	return strings.TrimSpace(r.Header.Get("X-SIPTrace-Token"))
}

func strconvFormatFloat(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
