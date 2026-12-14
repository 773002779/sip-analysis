// Package config 加载 agent/server 的 YAML 配置并做校验与默认值填充。
package config

import (
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// AgentConfig 是 agent 角色配置。
type AgentConfig struct {
	AgentID           string `yaml:"agent_id"`
	Host              string `yaml:"host"`
	ServerAddr        string `yaml:"server_addr"`
	MetricsAddr       string `yaml:"metrics_addr"`
	Iface             string `yaml:"iface"`
	BPF               string `yaml:"bpf"`
	ReplayPcap        string `yaml:"replay_pcap"`
	RingDir           string `yaml:"ring_dir"`
	RingBytes         int64  `yaml:"ring_bytes"`
	BatchMs           int    `yaml:"batch_ms"`
	QueueSize         int    `yaml:"queue_size"`
	StreamIntervalSec int    `yaml:"stream_interval_sec"`
}

// ServerConfig 是 server 角色配置。
type ServerConfig struct {
	ListenAddr     string `yaml:"listen_addr"`
	DBPath         string `yaml:"db"`
	WebAddr        string `yaml:"web_addr"`
	Web            *bool  `yaml:"web"`
	IdleTimeoutSec int    `yaml:"idle_timeout_sec"`
	RetentionDays  int    `yaml:"retention_days"`
	B2BUAWindowMs  int64  `yaml:"b2bua_window_ms"`
}

// WebEnabled 返回 Web 界面是否启用：未配置时默认启用。
func (c ServerConfig) WebEnabled() bool {
	return c.Web == nil || *c.Web
}

// LoadAgent 加载并校验 agent 配置。
func LoadAgent(path string) (AgentConfig, error) {
	var c AgentConfig
	if err := decode(path, &c); err != nil {
		return c, err
	}
	setAgentDefaults(&c)
	if c.AgentID == "" {
		return c, errors.New("配置缺少 agent_id")
	}
	if c.ServerAddr == "" {
		return c, errors.New("配置缺少 server_addr")
	}
	if err := validateAgentValues(c); err != nil {
		return c, err
	}
	return c, nil
}

// LoadStandalone 加载 standalone（单机）配置：与 LoadAgent 相同的解码与默认值，
// 但只要求 agent_id——单机不经 gRPC，无需 server_addr。取值校验保持一致。
func LoadStandalone(path string) (AgentConfig, error) {
	var c AgentConfig
	if err := decode(path, &c); err != nil {
		return c, err
	}
	setAgentDefaults(&c)
	if c.AgentID == "" {
		return c, errors.New("配置缺少 agent_id")
	}
	if err := validateAgentValues(c); err != nil {
		return c, err
	}
	return c, nil
}

// validateAgentValues 校验 agent 侧数值项必须为正数（零值已由默认值填充）。
func validateAgentValues(c AgentConfig) error {
	if c.BatchMs <= 0 || c.QueueSize <= 0 || c.StreamIntervalSec <= 0 || c.RingBytes <= 0 {
		return fmt.Errorf("取值非法：batch_ms/queue_size/stream_interval_sec/ring_bytes 必须为正数")
	}
	return nil
}

// LoadServer 加载并校验 server 配置。
func LoadServer(path string) (ServerConfig, error) {
	var c ServerConfig
	if err := decode(path, &c); err != nil {
		return c, err
	}
	setServerDefaults(&c)
	if c.DBPath == "" {
		return c, errors.New("配置缺少 db")
	}
	if c.IdleTimeoutSec <= 0 || c.RetentionDays <= 0 || c.B2BUAWindowMs <= 0 {
		return c, fmt.Errorf("取值非法：idle_timeout_sec/retention_days/b2bua_window_ms 必须为正数")
	}
	return c, nil
}

func decode(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("打开配置 %s 失败: %w", path, err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			// 空文件视为空配置，交由后续校验给出中文错误。
			return nil
		}
		return fmt.Errorf("解析配置 %s 失败: %w", path, err)
	}
	return nil
}

func setAgentDefaults(c *AgentConfig) {
	if c.MetricsAddr == "" {
		c.MetricsAddr = ":9100"
	}
	if c.BPF == "" {
		c.BPF = "udp and (port 5060 or (portrange 10000-65535))"
	}
	if c.RingDir == "" {
		c.RingDir = "data/pcap"
	}
	if c.RingBytes == 0 {
		c.RingBytes = 2 << 30
	}
	if c.BatchMs == 0 {
		c.BatchMs = 200
	}
	if c.QueueSize == 0 {
		c.QueueSize = 4096
	}
	if c.StreamIntervalSec == 0 {
		c.StreamIntervalSec = 5
	}
	if c.Host == "" {
		if h, err := os.Hostname(); err == nil {
			c.Host = h
		}
	}
}

func setServerDefaults(c *ServerConfig) {
	if c.ListenAddr == "" {
		c.ListenAddr = ":9090"
	}
	if c.WebAddr == "" {
		c.WebAddr = ":8080"
	}
	if c.IdleTimeoutSec == 0 {
		c.IdleTimeoutSec = 60
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = 7
	}
	if c.B2BUAWindowMs == 0 {
		c.B2BUAWindowMs = 2000
	}
}
