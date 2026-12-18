package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"strings"
	"testing"
)

func TestSecretRoundTripAndMask(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	enc, err := EncryptSecret(master, "sk-test-1234abcd")
	if err != nil {
		t.Fatal(err)
	}
	if enc == "sk-test-1234abcd" || len(enc) < len("enc:v1:") {
		t.Fatalf("密文格式错误: %q", enc)
	}
	got, err := DecryptSecret(master, enc)
	if err != nil || got != "sk-test-1234abcd" {
		t.Fatalf("解密错误: %q err=%v", got, err)
	}
	enc2, _ := EncryptSecret(master, "sk-test-1234abcd")
	if enc2 == enc {
		t.Fatal("随机 nonce 应产生不同密文")
	}
	if got, err := DecryptSecret(make([]byte, 32), enc); err == nil || got != "" {
		t.Fatal("错误主密钥应解密失败")
	}
	if MaskSecret("sk-test-1234abcd") != "****abcd" {
		t.Fatalf("掩码错误: %q", MaskSecret("sk-test-1234abcd"))
	}
	if MaskSecret("") != "" {
		t.Fatal("空密钥掩码应为空")
	}
}

func TestSecretRejectsTamperAndBadMaster(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	enc, err := EncryptSecret(master, "sk-test-1234abcd")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "enc:v1:"))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01 // 翻转密文最后一位（认证标签）
	tampered := "enc:v1:" + base64.StdEncoding.EncodeToString(raw)
	if got, err := DecryptSecret(master, tampered); err == nil || got != "" {
		t.Fatalf("被篡改的密文不应解出明文: %q err=%v", got, err)
	}
	for _, bad := range [][]byte{make([]byte, 16), make([]byte, 0), make([]byte, 33)} {
		if _, err := EncryptSecret(bad, "x"); err == nil {
			t.Fatalf("长度 %d 的主密钥应被拒绝", len(bad))
		}
		if _, err := DecryptSecret(bad, enc); err == nil {
			t.Fatalf("长度 %d 的主密钥不应解密", len(bad))
		}
	}
	if got, err := DecryptSecret(master, "plain-text-not-encrypted"); err == nil || got != "" {
		t.Fatal("非 enc:v1: 前缀应报错")
	}
	if MaskSecret("abcd") != "****" || MaskSecret("abcde") != "****bcde" {
		t.Fatalf("掩码规则错误: %q %q", MaskSecret("abcd"), MaskSecret("abcde"))
	}
}

// TestSecretBindsContext 用固定 nonce、按约定附加数据手工加密出的「黄金密文」
// 钉住落库格式：加解密任一侧漏传附加数据 siptrace-ai-key-v1 都无法还原。
func TestSecretBindsContext(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{7}, gcm.NonceSize())
	sealed := gcm.Seal(nil, nonce, []byte("sk-golden"), []byte("siptrace-ai-key-v1"))
	enc := "enc:v1:" + base64.StdEncoding.EncodeToString(append(nonce, sealed...))
	got, err := DecryptSecret(master, enc)
	if err != nil || got != "sk-golden" {
		t.Fatalf("按约定格式加密的密文应能解出: %q err=%v", got, err)
	}
}
