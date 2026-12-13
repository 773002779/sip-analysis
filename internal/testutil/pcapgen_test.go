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

func TestWriteRTPPCAP(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rtp.pcap")
	// 12 字节 RTP 头 + 160 字节 PCMA
	hdr := []byte{0x80, 0x08, 0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 1}
	pkt := append(hdr, make([]byte, 160)...)
	err := WriteRTPPCAP(p, []RTPPacket{{
		SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, Payload: pkt,
	}})
	if err != nil { t.Fatal(err) }
	if fi, err := os.Stat(p); err != nil || fi.Size() < 100 {
		t.Fatalf("文件过小或不存在: %v %v", fi, err)
	}
}
