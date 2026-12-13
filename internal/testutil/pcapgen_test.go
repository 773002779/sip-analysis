package testutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteSIPPCAP(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "out.pcap")
	err := WriteSIPPCAP(p, []UDPPacket{{
		SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
		SrcPort: 5060, DstPort: 5060,
		Payload: []byte("INVITE sip:200@10.0.0.2 SIP/2.0\r\n\r\n"),
	}})
	if err != nil { t.Fatal(err) }
	fi, err := os.Stat(p)
	if err != nil { t.Fatal(err) }
	if fi.Size() < 100 { t.Errorf("pcap 文件过小: %d", fi.Size()) }
}
