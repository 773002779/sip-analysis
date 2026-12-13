// Package pipeline 从 pcap 包源驱动整条分析流水线：
// 5060 分流 → SIP 解析 → 对话状态机 → 攒批入库，原始包同步写证据环。
package pipeline

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"siptrace/internal/dialog"
	"siptrace/internal/pcapring"
	"siptrace/internal/sip"
	"siptrace/internal/store"
)

// Run 从任意包源（离线文件或 live handle）驱动整条流水线。
// ring 可为 nil（测试场景）。
func Run(ctx context.Context, src gopacket.PacketDataSource,
	st *store.Store, tr *dialog.Tracker, ring *pcapring.Ring) error {

	var mu sync.Mutex // 保护 msgBuf 并发安全（单 goroutine 内实际无竞争，防御未来）
	msgBuf := make([]store.MsgRow, 0, 128)
	changed := map[string]struct{}{}
	flush := func() {
		mu.Lock()
		defer mu.Unlock()
		if len(msgBuf) == 0 {
			return
		}
		if err := st.SaveMsgs(msgBuf); err != nil {
			// 存储 IO 错误在 M1 记日志后继续（丢这一批比停整条流水线代价小）
			// TODO(M2): 接入结构化日志
		}
		msgBuf = msgBuf[:0]
		for callID := range changed {
			if c := tr.CallByID(callID); c != nil {
				st.UpsertCall(toCallRow(c))
			}
		}
		changed = map[string]struct{}{}
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				flush()
			}
		}
	}()

	for {
		data, ci, err := src.ReadPacketData()
		if err == io.EOF { // 干净读尽（pcapgo 经 io.ReadFull 返回裸 io.EOF 哨兵）
			flush()
			return nil
		}
		if err != nil { // 截断/损坏等读错误：报错而非静默当作正常结束
			flush()
			return err
		}
		if ring != nil {
			if err := ring.WritePacket(ci, data); err != nil {
				// 证据环写失败不阻断分析路径
			}
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
		udpLayer := pkt.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			continue
		}
		udp, _ := udpLayer.(*layers.UDP)
		if udp.SrcPort != 5060 && udp.DstPort != 5060 {
			continue
		}
		// M2 hook: 此处分流 RTP（非 5060 且载荷头版 2/载荷类型<64 判 RTP）
		msg, err := sip.Parse(udp.Payload)
		if err != nil {
			continue // 非 SIP 或畸形，丢弃
		}
		c := tr.Feed(msg)
		if c == nil {
			continue
		}
		mu.Lock()
		msgBuf = append(msgBuf, store.MsgRow{
			CallID: msg.CallID, Ts: ci.Timestamp.UnixMilli(),
			Method: msg.Method, Status: msg.Status,
			IsRequest: msg.IsRequest, Raw: msg.Raw,
		})
		changed[msg.CallID] = struct{}{}
		bufLen := len(msgBuf) // 在锁内取长度，避免与 ticker goroutine 的 flush 竞争
		mu.Unlock()
		if bufLen >= 100 {
			flush()
		}
	}
}

func toCallRow(c *dialog.Call) store.CallRow {
	r := store.CallRow{
		CallID: c.CallID, From: c.From, To: c.To,
		State: c.State.String(),
		StartedAt: c.StartedAt.UnixMilli(), EndedAt: c.EndedAt.UnixMilli(),
		HasProblem: c.HasProblem,
	}
	return r
}
