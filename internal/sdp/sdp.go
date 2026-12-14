package sdp

import (
	"errors"
	"strconv"
	"strings"
)

// Session 是 SDP 的排障视角子集：连接地址与媒体行。
type Session struct {
	ConnAddr string      // 会话级 c= 行地址（媒体行缺 c= 时继承）
	Media    []MediaDesc // m= 行列表
}

type MediaDesc struct {
	Port   int    // m= 端口
	AVP    int    // 第一个载荷类型
	Rtpmap string // "PCMA/8000"（无 a=rtpmap 时为空）
}

// FromSIP 从 SIP 原文提取消息体并解析 SDP（无消息体或非 v=0 开头返回错误）。
func FromSIP(raw string) (*Session, error) {
	i := strings.Index(raw, "\r\n\r\n")
	if i < 0 {
		return nil, errors.New("SIP 消息无消息体")
	}
	body := raw[i+4:]
	if !strings.HasPrefix(body, "v=0") {
		return nil, errors.New("消息体不是 SDP")
	}
	return Parse([]byte(body))
}

// Parse 解析 SDP 文本体。
func Parse(raw []byte) (*Session, error) {
	s := string(raw)
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("空 SDP")
	}
	ses := &Session{}
	var pending *MediaDesc
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if len(ln) < 2 || ln[1] != '=' {
			continue
		}
		key, val := ln[0], ln[2:]
		switch key {
		case 'c':
			fields := strings.Fields(val)
			if len(fields) >= 3 && ses.ConnAddr == "" && pending == nil {
				ses.ConnAddr = fields[len(fields)-1]
			}
		case 'm':
			fields := strings.Fields(val)
			if len(fields) < 2 {
				break
			}
			p, _ := strconv.Atoi(fields[1])
			avp := 0
			if len(fields) >= 4 {
				avp, _ = strconv.Atoi(fields[3])
			}
			ses.Media = append(ses.Media, MediaDesc{Port: p, AVP: avp})
			pending = &ses.Media[len(ses.Media)-1]
		case 'a':
			if strings.HasPrefix(val, "rtpmap:") && pending != nil {
				// a=rtpmap:8 PCMA/8000 → "PCMA/8000"
				// 仅接受与当前 m= 行第一个载荷（AVP）匹配的 rtpmap，
				// 避免多载荷行（如 G.711+DTMF）被最后一个 a=rtpmap 覆盖
				parts := strings.SplitN(val[len("rtpmap:"):], " ", 2)
				if len(parts) == 2 {
					if id, err := strconv.Atoi(parts[0]); err == nil && id == pending.AVP {
						pending.Rtpmap = parts[1]
					}
				}
			}
		}
	}
	if len(ses.Media) == 0 {
		return nil, errors.New("无 m= 行")
	}
	return ses, nil
}
