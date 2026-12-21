package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const (
	pbkdf2Iter   = 210000
	pbkdf2KeyLen = 32
	saltLen      = 16
	minPassword  = 10
	// passwordAlphabet 去掉 0/O/1/l/I 等易混字符。
	passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	maxPBKDF2Iter    = 5000000 // 库中迭代数的上限：防止被改成极大值后每次校验长时间占 CPU（约为现行值的 24 倍余量）
)

// HashPassword 生成 pbkdf2-sha256$210000$<salt-b64>$<hash-b64>。
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iter,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword 常量时间比较；格式非法一律返回 false。
func VerifyPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 || iter > maxPBKDF2Iter {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ValidatePassword 执行密码策略：≥10 字符且不等于用户名。
func ValidatePassword(username, pw string) error {
	if len([]rune(pw)) < minPassword {
		return fmt.Errorf("密码至少 %d 个字符", minPassword)
	}
	if username != "" && pw == username {
		return errors.New("密码不能与用户名相同")
	}
	return nil
}

// RandomPassword 生成 16 位初始密码（字母+数字，去掉易混字符）。
func RandomPassword() (string, error) {
	var b strings.Builder
	for i := 0; i < 16; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(passwordAlphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(passwordAlphabet[n.Int64()])
	}
	return b.String(), nil
}
