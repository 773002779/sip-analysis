package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestPasswordHashAndVerify(t *testing.T) {
	enc, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "pbkdf2-sha256$210000$") {
		t.Fatalf("哈希格式错误: %s", enc)
	}
	if !VerifyPassword(enc, "correct horse battery") {
		t.Fatal("正确密码应通过")
	}
	if VerifyPassword(enc, "wrong password") {
		t.Fatal("错误密码不应通过")
	}
	if VerifyPassword("garbage", "x") {
		t.Fatal("非法哈希应返回 false")
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	if err := ValidatePassword("admin", "short"); err == nil {
		t.Fatal("过短密码应报错")
	}
	if err := ValidatePassword("admin", "admin"); err == nil {
		t.Fatal("密码等于用户名应报错")
	}
	if err := ValidatePassword("admin", "long-enough-1"); err != nil {
		t.Fatalf("合法密码被拒: %v", err)
	}
}

func TestRandomPasswordAndToken(t *testing.T) {
	pw, err := RandomPassword()
	if err != nil || len(pw) != 16 {
		t.Fatalf("随机密码错误: %q err=%v", pw, err)
	}
	for _, r := range pw {
		if !strings.ContainsRune("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", r) {
			t.Fatalf("随机密码含易混字符 %q", r)
		}
	}
	tok, hash, err := NewToken()
	if err != nil || tok == "" || hash == "" || hash == tok {
		t.Fatalf("token 生成错误: %q %q err=%v", tok, hash, err)
	}
	if HashToken(tok) != hash {
		t.Fatal("HashToken 与 NewToken 不一致")
	}
}

func TestValidatePasswordBoundary(t *testing.T) {
	if err := ValidatePassword("admin", "123456789"); err == nil {
		t.Fatal("9 字符密码应报错")
	}
	if err := ValidatePassword("admin", "1234567890"); err != nil {
		t.Fatalf("恰好 10 字符应通过: %v", err)
	}
	if err := ValidatePassword("", "1234567890"); err != nil {
		t.Fatalf("用户名为空时不应做同名判断: %v", err)
	}
}

func TestVerifyPasswordRejectsMalformed(t *testing.T) {
	enc, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(enc, "$")
	if len(parts) != 4 {
		t.Fatalf("哈希应为 4 段: %q", enc)
	}
	// 迭代次数参与派生：被篡改的 iter 不应通过。
	tampered := "pbkdf2-sha256$209999$" + parts[2] + "$" + parts[3]
	for _, bad := range []string{
		"", "md5$1$a$b", "pbkdf2-sha256$x$a$b", "pbkdf2-sha256$1$!!$!!",
		"pbkdf2-sha256$1$", tampered,
		"pbkdf2-sha256$5000001$" + parts[2] + "$" + parts[3],
	} {
		if VerifyPassword(bad, "correct horse battery") {
			t.Fatalf("非法/被篡改哈希不应通过: %q", bad)
		}
	}
}

func TestNewTokenShapeAndUniqueness(t *testing.T) {
	t1, h1, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	t2, h2, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if t1 == t2 || h1 == h2 {
		t.Fatal("两次生成的 token 不应相同")
	}
	if len(t1) != 43 || len(h1) != 64 {
		t.Fatalf("token 应为 32 字节 base64url（43 字符）、hash 应为 sha256 hex（64 字符）: %d %d", len(t1), len(h1))
	}
	if HashToken("") == h1 {
		t.Fatal("空 token 的 hash 不应等于有效 token 的 hash")
	}
}

// 简报 TestValidatePasswordPolicy 的"密码等于用户名"断言用的是 5 字符的 "admin"，
// 会先被长度规则（≥10）拒绝，无法证明"同用户名"规则本身生效。
// 这里用户名与密码都足够长，确保命中的是同用户名规则而非长度规则。
func TestValidatePasswordEqualsUsername(t *testing.T) {
	if err := ValidatePassword("admin12345", "admin12345"); err == nil {
		t.Fatal("密码等于用户名应报错")
	}
	if err := ValidatePassword("admin12345", "admin123456"); err != nil {
		t.Fatalf("与用户名不同的合法密码被拒: %v", err)
	}
}

func TestPasswordHashShapeAndSalt(t *testing.T) {
	enc, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(enc, "$")
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) != 16 {
		t.Fatalf("盐应为 16 字节: %d err=%v", len(salt), err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(key) != 32 {
		t.Fatalf("哈希应为 32 字节: %d err=%v", len(key), err)
	}
	enc2, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Split(enc2, "$")[2] == parts[2] {
		t.Fatal("两次哈希的盐应不同")
	}
}

func TestValidatePasswordCountsRunes(t *testing.T) {
	if err := ValidatePassword("admin", strings.Repeat("密", 10)); err != nil {
		t.Fatalf("10 个汉字应通过（长度按字符计）: %v", err)
	}
	if err := ValidatePassword("admin", strings.Repeat("密", 9)); err == nil {
		t.Fatal("9 个汉字应报错")
	}
}
