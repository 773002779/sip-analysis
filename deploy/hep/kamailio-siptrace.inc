# kamailio-siptrace.inc — kamailio HEP3 信令外发配置片段（M8）。
# 合并方式：loadmodule/modparam 追加到 kamailio.cfg 头部 loadmodule 区
#（必须在调用之前，放文件尾会启动失败）；request/reply 路由各加一行
# sip_trace。模块已在镜像内（kamailio 5.8.8），重建 kamailio 镜像后生效。
# 回滚 = 删除该 cfg 块并重建镜像。
#
# 实测要点（kamailio 5.8.8，2026-12-24）：
#   - sip_trace 用 3 参数形式 sip_trace("d", "", "m")：1 参数版首参会被当
#     dup URI 解析（"d" → bad dup uri）；"d" 作 dest 时直接用下方 modparam。
#   - hep_mode_on=1 必须显式开启（否则 duplicate 走 plain SIP 不走 HEP）。
#   - kamailio 5.8 没有 duplicate_with_hep 参数；用 hep_version/hep_capture_id。
#   - 本模块输出的 chunk 头是 vendor+type+length（6B），server 侧已兼容。
#   - 不碰 fault.sh 的 #FAULT_F*# 注入行；trace_to_database=0 只发 duplicate。
#   - 生产启用前先压测 duplicate 对 CPU 的影响（实验室流量下可忽略）。

loadmodule "siptrace.so"
modparam("siptrace", "duplicate_uri", "sip:172.20.0.1:9060")
modparam("siptrace", "hep_mode_on", 1)
modparam("siptrace", "hep_version", 3)
modparam("siptrace", "hep_capture_id", 1)
modparam("siptrace", "trace_to_database", 0)

# 路由挂点（示例，按实际 cfg 的路由块放置）：
# request_route 内：      sip_trace("d", "", "m");
# onreply_route 内：      sip_trace("d", "", "m");
