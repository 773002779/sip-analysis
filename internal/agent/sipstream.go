// sipstream.go：SIP over TCP 流重组（M12.2）。
//
// 生产环境大量部署 SIP over TCP（运营商侧普遍，端口非标也常见）。UDP 报文
// 一包一条消息；TCP 是字节流——一条 SIP 消息可能跨多个段、多个段也可能
// 粘连多条消息。本文件把 TCP 段重组回 SIP 消息序列：
//
//   - 请求/响应按「首行 + 头部」解析 Content-Length（缺省 0）；
//     消息边界 = 头部结束（\r\n\r\n）+ Content-Length 字节；
//   - 重组上限（maxMessageBytes，默认 65535，与 UDP 包上限同口径）防恶意
//     巨型 Content-Length 撑爆内存；
//   - 每连接独立重组缓冲（key = 四元组）；超时/上限溢出丢弃该连接缓冲
//     （TCP 失步无法恢复，等重传重建）；
//   - TLS 段密文无法解析：不是合法 SIP 首 → 计入 other 丢弃（不进缓冲）。
//
// 上报口径：重组出的消息与 UDP 路径完全同形（sip.Parse → SipRecord），
// classification 用 TCP 四元组，与 UDP 一致。
package agent

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

// tcpMsgLimit 单条 SIP-over-TCP 消息上限（与 UDP 65535 同口径）。
const tcpMsgLimit = 65535

// tcpStreamTTL 重组缓冲的空闲回收时间：一条 TCP 流超过该时长没有任何新段，
// 其缓冲视为死流回收（防止长时间运行内存泄漏）。
const tcpStreamTTL = 5 * time.Minute

// tcpReassembler 管理 多条 TCP 流的 SIP 消息重组。
type tcpReassembler struct {
	mu      sync.Mutex
	streams map[string]*tcpStreamBuf
	max     int // 单消息上限
}

func newTCPReassembler() *tcpReassembler {
	return &tcpReassembler{streams: map[string]*tcpStreamBuf{}, max: tcpMsgLimit}
}

// tcpStreamBuf 是一条 TCP 流的重组缓冲。
type tcpStreamBuf struct {
	data     []byte
	lastSeen time.Time
	// contentLen 是当前消息还差的正文字节数；-1 表示头部还没读完。
	contentLen int
}

// has 判断某条流是否已有缓冲（半条消息在路上）。用于避免每个 TCP 段都
// 无脑进缓冲：TLS 密文段不认识 SIP 首部且无既有流 → 直接跳过。
func (r *tcpReassembler) has(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.streams[key]
	return ok
}

// feed 喂入一个 TCP 段（同四元组 key 的段必须按序调用），返回重组出的
// 完整 SIP 消息（可能 0/1/N 条）。buf 语义：段按序到达（内核保证同一连接
// 的段有序），异常时丢弃缓冲。
func (r *tcpReassembler) feed(key string, payload []byte, now time.Time) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gcLocked(now)
	st, ok := r.streams[key]
	if !ok {
		st = &tcpStreamBuf{contentLen: -1}
		r.streams[key] = st
	}
	st.lastSeen = now
	st.data = append(st.data, payload...)
	if len(st.data) > r.max*2 { // 失步保护：远超单消息上限仍组不出 → 丢弃重来
		r.dropLocked(key)
		return nil
	}
	var msgs [][]byte
	for {
		msg, ok := st.tryMessage()
		if !ok {
			break
		}
		msgs = append(msgs, msg)
	}
	if len(msgs) > 0 && len(st.data) == 0 {
		r.dropLocked(key) // 空缓冲即时回收，保持 map 小
	}
	return msgs
}

// tryMessage 从缓冲切出一条完整 SIP 消息；不够时返回 ok=false。
// 状态机：contentLen=-1 → 找头部边界（\r\n\r\n）→ 解析 Content-Length →
// 等正文补齐 → 切出并复位。
func (s *tcpStreamBuf) tryMessage() ([]byte, bool) {
	if s.contentLen < 0 {
		hdrEnd := findDoubleCRLF(s.data)
		if hdrEnd < 0 {
			// 头部都没到齐：若缓冲已超上限（垃圾流），上层会兜底丢弃。
			return nil, false
		}
		cl := parseContentLength(s.data[:hdrEnd])
		if cl < 0 || cl > tcpMsgLimit {
			return nil, false // 非法/超限 Content-Length：上层处理
		}
		s.contentLen = cl
	}
	total := len(s.data) // 头部结束位置之前的部分已在 data 里
	// 消息总长 = 头部（到 \r\n\r\n 为止）+ 正文。头部边界此时必然已知
	// （contentLen >= 0 意味着头部已经找过），重新定位边界：
	hdrEnd := findDoubleCRLF(s.data)
	if hdrEnd < 0 {
		s.contentLen = -1
		return nil, false
	}
	total = hdrEnd + s.contentLen
	if len(s.data) < total {
		return nil, false // 正文未到齐
	}
	msg := make([]byte, total)
	copy(msg, s.data[:total])
	s.data = s.data[total:]
	s.contentLen = -1
	return msg, true
}

// findDoubleCRLF 返回 \r\n\r\n 结束位置（含），找不到返回 -1。
func findDoubleCRLF(b []byte) int {
	i := strings.Index(string(b), "\r\n\r\n")
	if i < 0 {
		return -1
	}
	return i + 4
}

// parseContentLength 从 SIP 头部字节里解析 Content-Length（大小写不敏感）；
// 缺省 0；非法返回 -1。
func parseContentLength(hdr []byte) int {
	for _, line := range strings.Split(string(hdr), "\r\n") {
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[:i]))
		if name == "content-length" {
			v, err := strconv.Atoi(strings.TrimSpace(line[i+1:]))
			if err != nil || v < 0 {
				return -1
			}
			return v
		}
	}
	return 0
}

// dropLocked 丢弃一条流的缓冲。
func (r *tcpReassembler) dropLocked(key string) {
	delete(r.streams, key)
}

// gcLocked 回收超时死流的缓冲（每次 feed 触发，量小频低，无需独立 ticker）。
func (r *tcpReassembler) gcLocked(now time.Time) {
	if len(r.streams) == 0 {
		return
	}
	for k, st := range r.streams {
		if now.Sub(st.lastSeen) > tcpStreamTTL {
			delete(r.streams, k)
		}
	}
}

// tcpStreamKey 生成流唯一键（与 dedupKey 口径一致：四元组；TCP 端口本身
// 唯一，双方 IP:port 任意拼即可保证唯一）。
func tcpStreamKey(srcIP string, srcPort, dstPort int, dstIP string) string {
	return srcIP + "|" + strconv.Itoa(srcPort) + ">" + dstIP + "|" + strconv.Itoa(dstPort)
}
