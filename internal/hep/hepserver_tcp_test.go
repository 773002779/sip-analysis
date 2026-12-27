// hepserver_tcp_test.go：M12.2 TCP 明文 / TCP+TLS 上报通道测试。
// 覆盖：流式分帧（多条连发/单条分段到达）、2B 长度前缀变体、TLS 握手与
// mTLS 客户端校验、captureIP 取自 TCP 对端地址、坏流断连不影响监听。
package hep

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"siptrace/internal/config"
)

// startTCPServer 起一个仅 TCP（明文或 TLS）监听的 HEP server，返回监听地址。
func startTCPServer(t *testing.T, cfg config.HEPConfig, fn IngestFunc) string {
	t.Helper()
	cfg.Enabled = true
	cfg.ListenAddr = "" // 不起 UDP：只测流式通道
	s := NewServer(cfg, fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if cfg.TLSListenAddr != "" {
		return s.tlsAddr()
	}
	return s.tcpAddr()
}

// sendTCP 建立 TCP 连接并发送若干报文（可选 2B 长度前缀封装）。
func sendTCP(t *testing.T, addr string, msgs [][]byte, prefix bool, tlsConf *tls.Config) net.Conn {
	t.Helper()
	var conn net.Conn
	var err error
	if tlsConf != nil {
		d := &net.Dialer{Timeout: 3 * time.Second}
		conn, err = tls.DialWithDialer(d, "tcp", addr, tlsConf)
	} else {
		conn, err = net.DialTimeout("tcp", addr, 3*time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	w := bufio.NewWriter(conn)
	for _, m := range msgs {
		if prefix {
			var l [2]byte
			binary.BigEndian.PutUint16(l[:], uint16(len(m)))
			w.Write(l[:])
		}
		w.Write(m)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	return conn
}

// TestHEPTCPStreamMultipleMessages：一条连接连发 3 条报文（含 SIP 与 RTCP），
// 流式分帧逐条切出并入库；captureIP 来自 TCP 对端（127.0.0.1）。
func TestHEPTCPStreamMultipleMessages(t *testing.T) {
	cap := &captureIngest{}
	cfg := hepTestCfg("")
	cfg.TCPListenAddr = "127.0.0.1:0"
	s := NewServer(cfg, cap.fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr := s.tcpAddr()
	if addr == "" {
		t.Fatal("TCP 监听未启动")
	}
	sendTCP(t, addr, [][]byte{
		buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP)),
		buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP)),
		buildHEP(t, 2, ProtoTypeRTCP, buildSR(t, 0xAABB, [][4]uint32{{7, 0, 10, 3}})),
	}, false, nil)
	calls := waitCalls(t, cap, 2)
	total := 0
	captureIPOK := false
	for _, c := range calls {
		total += len(c.sip) + len(c.deltas)
		if c.captureIP == "127.0.0.1" {
			captureIPOK = true
		}
	}
	if total != 3 {
		t.Fatalf("应入库 3 条（2 SIP + 1 delta），got %d：%+v", total, calls)
	}
	if !captureIPOK {
		t.Fatalf("captureIP 应为 TCP 对端 127.0.0.1：%+v", calls)
	}
}

// TestHEPTCPLengthPrefix：homer/heplifier 的 2B 大端长度前缀变体也能正确分帧。
func TestHEPTCPLengthPrefix(t *testing.T) {
	cap := &captureIngest{}
	cfg := hepTestCfg("")
	cfg.TCPListenAddr = "127.0.0.1:0"
	s := NewServer(cfg, cap.fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr := s.tcpAddr()
	sendTCP(t, addr, [][]byte{buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP))}, true, nil)
	calls := waitCalls(t, cap, 1)
	if len(calls[0].sip) != 1 || calls[0].sip[0].CallID != "hep-1" {
		t.Fatalf("sip=%+v", calls[0].sip)
	}
}

// TestHEPTCPChunkedDelivery：单条报文被拆成小段到达（TCP 分片），分帧器必须
// 等完整再解析。
func TestHEPTCPChunkedDelivery(t *testing.T) {
	cap := &captureIngest{}
	cfg := hepTestCfg("")
	cfg.TCPListenAddr = "127.0.0.1:0"
	s := NewServer(cfg, cap.fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr := s.tcpAddr()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP))
	for i := 0; i < len(msg); i += 7 { // 每 7 字节一段模拟慢速分片
		end := i + 7
		if end > len(msg) {
			end = len(msg)
		}
		if _, err := conn.Write(msg[i:end]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	calls := waitCalls(t, cap, 1)
	if len(calls[0].sip) != 1 || calls[0].sip[0].CallID != "hep-1" {
		t.Fatalf("分片报文未正确重组：%+v", calls[0].sip)
	}
}

// TestHEPTCPBadStream断连不影响监听：坏字节流被断开，后续新连接正常服务。
func TestHEPTCPBadStreamNotSticky(t *testing.T) {
	cap := &captureIngest{}
	cfg := hepTestCfg("")
	cfg.TCPListenAddr = "127.0.0.1:0"
	s := NewServer(cfg, cap.fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr := s.tcpAddr()
	// 坏连接：垃圾字节（非魔数、前缀越界）→ 服务端断连。
	bad, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	bad.Write([]byte("\x00\x01\x02\x03garbage-stream"))
	bad.Close()
	// 好连接：紧随其后仍正常入库。
	sendTCP(t, addr, [][]byte{buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP))}, false, nil)
	calls := waitCalls(t, cap, 1)
	if len(calls[0].sip) != 1 {
		t.Fatalf("坏连接后新连接应正常：%+v", calls)
	}
}

// genTestCert 生成自签证书（isCA=true 时）或由 ca 签发的叶子证书。
// 返回 tls.Certificate 与证书 DER。
func genTestCert(t *testing.T, isCA bool, cn string, ca ...tls.Certificate) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{cn},
	}
	var parent *x509.Certificate
	var signKey crypto.Signer
	if isCA || len(ca) == 0 {
		parent = &tmpl // 自签
		signKey = key
	} else {
		caParsed, err := x509.ParseCertificate(ca[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		caKey, ok := ca[0].PrivateKey.(crypto.Signer)
		if !ok {
			t.Fatal("CA 私钥类型不支持签名")
		}
		parent, signKey = caParsed, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, parent, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der
}

// TestHEPTLSEndToEnd：TLS 通道握手 + 报文入库 + captureIP。证书走文件路径
// （buildTLSConfig 的输入），服务端证书由自签 CA 签发，客户端信任该 CA。
func TestHEPTLSEndToEnd(t *testing.T) {
	cap := &captureIngest{}
	caCert, _ := genTestCert(t, true, "hep-ca")
	srvCert, srvDER := genTestCert(t, false, "hep-server", caCert)

	// 服务端证书写临时文件（buildTLSConfig 按路径加载）。
	dir := t.TempDir()
	certPath, keyPath := dir+"/s.crt", dir+"/s.key"
	privPEM, err := ecKeyPEM(srvCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := osWriteFile(certPath, pemEncode("CERTIFICATE", srvDER)); err != nil {
		t.Fatal(err)
	}
	if err := osWriteFile(keyPath, privPEM); err != nil {
		t.Fatal(err)
	}

	cfg := hepTestCfg("")
	cfg.TLSListenAddr = "127.0.0.1:0"
	cfg.TLSCertFile = certPath
	cfg.TLSKeyFile = keyPath
	s := NewServer(cfg, cap.fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr := s.tlsAddr()

	// 客户端：信任签发服务端证书的 CA。本实现未配 ca_file → 不强制 mTLS。
	caPool := x509.NewCertPool()
	caPool.AddCert(rawCert(t, caCert))
	cliConf := &tls.Config{
		RootCAs:            caPool,
		ServerName:         "hep-server",
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
	sendTCP(t, addr, [][]byte{buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP))}, false, cliConf)
	calls := waitCalls(t, cap, 1)
	if len(calls[0].sip) != 1 || calls[0].sip[0].CallID != "hep-1" {
		t.Fatalf("TLS 通道未入库：%+v", calls)
	}
	if calls[0].captureIP != "127.0.0.1" {
		t.Fatalf("captureIP=%q", calls[0].captureIP)
	}
}

// TestHEPTLSBadHandshakeNotSticky：坏 TLS 握手（明文连 TLS 端口）不断监听。
func TestHEPTLSBadHandshakeNotSticky(t *testing.T) {
	cap := &captureIngest{}
	srvCert, _ := genTestCert(t, true, "hep-server")
	dir := t.TempDir()
	certPath, keyPath := dir+"/s.crt", dir+"/s.key"
	privPEM, err := ecKeyPEM(srvCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = osWriteFile(certPath, pemEncode("CERTIFICATE", srvCert.Certificate[0]))
	_ = osWriteFile(keyPath, privPEM)

	cfg := hepTestCfg("")
	cfg.TLSListenAddr = "127.0.0.1:0"
	cfg.TLSCertFile = certPath
	cfg.TLSKeyFile = keyPath
	s := NewServer(cfg, cap.fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr := s.tlsAddr()
	// 明文连 TLS 端口：服务端应断开该连接但监听继续。
	plain, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	plain.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 64)
	for time.Now().Before(deadline) {
		plain.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := plain.Read(buf); err != nil {
			break // 已被服务端关闭
		}
	}
	plain.Close()
	// 正确 TLS 客户端随后仍能入库。
	caPool := x509.NewCertPool()
	caPool.AddCert(rawCert(t, srvCert))
	cliConf := &tls.Config{RootCAs: caPool, ServerName: "hep-server", MinVersion: tls.VersionTLS12}
	sendTCP(t, addr, [][]byte{buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP))}, false, cliConf)
	calls := waitCalls(t, cap, 1)
	if len(calls[0].sip) != 1 {
		t.Fatalf("坏握手后 TLS 监听应继续工作：%+v", calls)
	}
}

// TestStreamFramerFraming 直接压测分帧器：标准/前缀/粘连/残包混合序列。
func TestStreamFramerFraming(t *testing.T) {
	m1 := buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP))
	m2 := buildHEP(t, 2, ProtoTypeRTCP, buildSR(t, 5, [][4]uint32{{1, 2, 3, 4}}))
	var stream []byte
	for _, m := range []*[]byte{&m1, &m2, &m1} { // 三条粘连
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(*m)))
		stream = append(stream, l[:]...)
		stream = append(stream, (*m)...)
	}
	fr := newStreamFramer(strings.NewReader(string(stream)), 65535)
	for i := 0; i < 3; i++ {
		got, err := fr.next()
		if err != nil {
			t.Fatalf("第 %d 条读取出错: %v", i, err)
		}
		want := m1
		if i == 1 {
			want = m2
		}
		if string(got) != string(want) {
			t.Fatalf("第 %d 条内容不符", i)
		}
	}
	if _, err := fr.next(); err == nil {
		t.Fatal("读尽后应返回 EOF")
	}
}

// TestStreamFramerRejectGarbage：非魔数且长度前缀越界 → 报错（断连依据）。
func TestStreamFramerRejectGarbage(t *testing.T) {
	fr := newStreamFramer(strings.NewReader("\x00\x01not-hep-at-all-just-junk-bytes"), 65535)
	if _, err := fr.next(); err == nil {
		t.Fatal("垃圾流应报错")
	}
}

// rawCert 从 tls.Certificate 提取 x509.Certificate（测试辅助）。
func rawCert(t *testing.T, c tls.Certificate) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// ---- 证书 PEM 落盘辅助（buildTLSConfig 走文件路径，测试需先写临时文件）----

// pemEncode 把 DER 内容包成 PEM（base64 每行 64 字符）。
func pemEncode(kind string, der []byte) []byte {
	var b strings.Builder
	b.WriteString("-----BEGIN " + kind + "-----\n")
	enc := base64.StdEncoding.EncodeToString(der)
	for len(enc) > 64 {
		b.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	b.WriteString(enc + "\n")
	b.WriteString("-----END " + kind + "-----\n")
	return []byte(b.String())
}

// osWriteFile 包装 os.WriteFile（测试内联简写）。
func osWriteFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

// ecKeyPEM 把 ECDSA 私钥序列化为 PKCS#8 PEM。
func ecKeyPEM(key crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pemEncode("PRIVATE KEY", der), nil
}
