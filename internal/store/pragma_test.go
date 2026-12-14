package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

// TestOpenForwardSlashAbsolutePath 覆盖 Windows 常见配置形式 C:/data/sip.db：
// DSN 追加 "?_pragma=..." 后必须仍按普通文件路径打开（modernc 对非 file:
// 前缀只截取查询串，不做 URI 解析），不能把 "C:/..." 当成 URI scheme。
func TestOpenForwardSlashAbsolutePath(t *testing.T) {
	p := filepath.ToSlash(filepath.Join(t.TempDir(), "fwd.db"))
	if !filepath.IsAbs(p) {
		t.Fatalf("夹具路径应为绝对路径: %q", p)
	}
	st, err := Open(p)
	if err != nil {
		t.Fatalf("正斜杠绝对路径打开失败: %v", err)
	}
	defer st.Close()
	if err := st.UpsertCall(CallRow{CallID: "c1", StartedAt: 1}); err != nil {
		t.Fatal(err)
	}
	calls, err := st.ListCalls(CallFilter{Limit: 1})
	if err != nil || len(calls) != 1 {
		t.Fatalf("正斜杠路径库读写失败: calls=%+v err=%v", calls, err)
	}
}

// TestPragmasApplyToEveryPooledConnection C1 回归：PRAGMA 必须是连接级设置，
// 而不只是 Open 时第一条连接。同时持有两条 *sql.Conn 强制两个物理连接，
// 逐条断言 busy_timeout/synchronous/journal_mode。
func TestPragmasApplyToEveryPooledConnection(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	c1, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close() // 两条 Conn 同时持有 → 必为两个独立连接

	for i, c := range []*sql.Conn{c1, c2} {
		var busy int
		if err := c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
			t.Fatalf("连接 %d 读取 busy_timeout 失败: %v", i+1, err)
		}
		if busy != 5000 {
			t.Fatalf("连接 %d busy_timeout=%d，应为 5000", i+1, busy)
		}
		var sync int
		if err := c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync); err != nil {
			t.Fatalf("连接 %d 读取 synchronous 失败: %v", i+1, err)
		}
		if sync != 1 { // 1 = NORMAL
			t.Fatalf("连接 %d synchronous=%d，应为 1（NORMAL）", i+1, sync)
		}
		var mode string
		if err := c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
			t.Fatalf("连接 %d 读取 journal_mode 失败: %v", i+1, err)
		}
		if mode != "wal" {
			t.Fatalf("连接 %d journal_mode=%q，应为 wal", i+1, mode)
		}
	}
}

// TestConcurrentWritesNoBusy 是 C1 的行为级回归：4 个写者并发走公共 store
// 入口（UpsertCall + SaveMsgsHop），若额外池连接缺少 busy_timeout，SQLite 会
// 直接返回 SQLITE_BUSY（database is locked）。这里要求零错误。
func TestConcurrentWritesNoBusy(t *testing.T) {
	st := open(t)
	const writers, iters = 4, 20
	var wg sync.WaitGroup
	errCh := make(chan error, writers)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			hop := fmt.Sprintf("hop%d", w)
			for i := 0; i < iters; i++ {
				cid := fmt.Sprintf("c%d-%d", w, i)
				if err := st.UpsertCall(CallRow{CallID: cid, State: "answered",
					StartedAt: int64(1000 + i), EndedAt: int64(2000 + i)}); err != nil {
					errCh <- fmt.Errorf("writer %d upsert 第 %d 次: %w", w, i, err)
					return
				}
				if err := st.SaveMsgsHop(hop, []MsgRow{{CallID: cid, Ts: int64(100 + i),
					Method: "INVITE", IsRequest: true, Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}}); err != nil {
					errCh <- fmt.Errorf("writer %d 写信令第 %d 次: %w", w, i, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("并发写不应出现 SQLITE_BUSY 类错误: %v", err)
	}
}
