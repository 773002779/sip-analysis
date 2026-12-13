// Package capture 提供 live 抓包入口（构建标签隔离）。
//
// Linux 构建经 gopacket/pcap（libpcap）真实抓包（capture_linux.go）；
// 其余平台（如 Windows 开发机）Open 返回中文错误（capture_off.go），
// 保证本仓库在任何平台都可编译、测试都可运行。
package capture

import "github.com/google/gopacket"

// BPFSIPRTP 是 live 抓包的 BPF 表达式：SIP 信令（UDP 5060）加
// 全 UDP 非特权端口范围（RTP 媒体常用 10000-65535），在内核态过滤，
// 减少用户态拷贝。
const BPFSIPRTP = "udp and (port 5060 or (portrange 10000-65535))"

// Open 打开指定网卡的 live 抓包源：iface 为网卡名，bpf 为 BPF 过滤
// 表达式（一般传 BPFSIPRTP）。返回数据源与 Close 函数；非 linux 构
// 建返回错误（需要 libpcap/Npcap）。
//
// 本函数的实现在 build-tag 分支文件中（capture_linux.go / capture_off.go）。

// Source 是数据源类型：直接采用 gopacket.PacketDataSource（类型别名），
// 与 pipeline 等消费方兼容。
type Source = gopacket.PacketDataSource
