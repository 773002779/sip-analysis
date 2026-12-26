package sip

import (
	"errors"
	"strings"
)

// Parse 解析一条完整 SIP 消息（首行到空行为头部区）。
func Parse(raw []byte) (*Message, error) {
	s := string(raw)
	// 头部区结束于空行
	head := s
	if i := strings.Index(s, "\r\n\r\n"); i >= 0 {
		head = s[:i]
	}
	lines := strings.Split(head, "\r\n")
	if len(lines) == 0 || lines[0] == "" {
		return nil, errors.New("空消息")
	}
	m := &Message{Raw: s}
	first := lines[0]
		if strings.HasPrefix(first, "SIP/2.0 ") {
			m.Status = strings.TrimSpace(first[len("SIP/2.0 "):])
		} else {
			parts := strings.SplitN(first, " ", 2)
			if len(parts) < 2 || !isValidSIPMethod(parts[0]) {
				return nil, errors.New("首行无法解析: " + first)
			}
			m.Method = parts[0]
			m.IsRequest = true
		}
	for _, ln := range lines[1:] {
		name, val, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		v := strings.TrimSpace(val)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "call-id":
			m.CallID = v
		case "from":
			m.FromTag = extractTag(v)
			m.FromURI = extractURI(v)
		case "to":
			m.ToTag = extractTag(v)
			m.ToURI = extractURI(v)
		case "cseq":
			fields := strings.Fields(v)
			if len(fields) >= 2 {
				m.CSeqMethod = fields[1]
			}
		}
	}
	if m.CallID == "" && m.IsRequest && m.Method != "REGISTER" {
		return nil, errors.New("缺少 Call-ID")
	}
	return m, nil
}

func isValidSIPMethod(m string) bool {
	if len(m) < 3 || len(m) > 16 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !((c >= 'A' && c <= 'Z') || c == '-') {
			return false
		}
	}
	return true
}

func extractTag(h string) string {
	if i := strings.Index(h, "tag="); i >= 0 {
		rest := h[i+4:]
		for j := 0; j < len(rest); j++ {
			if rest[j] == ';' || rest[j] == '>' {
				return rest[:j]
			}
		}
		return rest
	}
	return ""
}

func extractURI(h string) string {
	// 优先取尖括号内的 URI；否则按 ; 截断取参数前的部分
	if i := strings.Index(h, "<"); i >= 0 {
		if j := strings.Index(h[i:], ">"); j > 0 {
			return h[i+1 : i+j]
		}
	}
	if i := strings.Index(h, ";"); i >= 0 {
		return h[:i]
	}
	return strings.TrimSpace(h)
}
