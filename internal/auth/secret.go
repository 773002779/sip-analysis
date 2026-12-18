package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const secretAD = "siptrace-ai-key-v1"

// EncryptSecret 用 AES-256-GCM 加密 API Key：enc:v1:<base64(nonce||ciphertext||tag)>。
func EncryptSecret(master []byte, plaintext string) (string, error) {
	if len(master) != 32 {
		return "", errors.New("主密钥必须为 32 字节（AES-256）")
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(plaintext), []byte(secretAD))
	raw := append(nonce, sealed...)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(raw), nil
}

// DecryptSecret 解密；主密钥变更/数据损坏时返回错误（调用方视为未配置）。
func DecryptSecret(master []byte, encoded string) (string, error) {
	if len(master) != 32 {
		return "", errors.New("主密钥必须为 32 字节（AES-256）")
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return "", errors.New("密文前缀非法")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("密文长度非法")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(secretAD))
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}
	return string(plain), nil
}

// MaskSecret 返回末 4 位掩码；空值返回空串。
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	return "****" + s[len(s)-4:]
}
