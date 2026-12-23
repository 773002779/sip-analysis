# kamailio-siptrace.inc — kamailio HEP3 信令外发配置片段（M8）。
# 合并方式：loadmodule/modparam 追加到 kamailio.cfg 头部 loadmodule 区
#（必须在调用之前，放文件尾会启动失败）；request/reply 路由各加一行
# sip_trace。模块已在镜像内（kamailio 5.8.8），重建 kamailio 镜像后生效。
# 回滚 = 删除该 cfg 块并重建镜像。
#
# 实测要点（kamailio 5.8.8，2026-12-24，完整核对表见 docs/08 §1.1/§5.2）：
#   - sip_trace 用 0 参数形式 sip_trace()（1 参数版首参会被当 dup URI 解析，
#     "d" → bad dup uri；3 参数 sip_trace("d","","m") 亦可行但语义绕）。
#   - trace_on=1 必须显式开启（默认 0，否则 sip_trace 全部静默跳过）。
#   - hep_mode_on=1 必须显式开启（否则 duplicate 走 plain SIP 不走 HEP）。
#   - kamailio 5.8 没有 duplicate_with_hep 参数；用 hep_version/hep_capture_id。
#   - 本模块输出的 chunk 头是 vendor+type+length（6B）且魔数后有 2B 总长，
#     server 侧已兼容（双布局自动探测）。
#   - cfg 是 COPY 进 kamailio 镜像的（非挂载）：改完必须
#     docker compose build kamailio && docker compose up -d kamailio。
#   - 不碰 fault.sh 的 #FAULT_F*# 注入行；trace_to_database=0 只发 duplicate。
#   - duplicate_uri 指向 siptrace server 的 HEP 入口（UDP），按部署改 IP。
#   - 生产启用前先压测 duplicate 对 CPU 的影响（实验室流量下可忽略）。
#
# 多租户（按项目区分）：hep_capture_id 即 server 侧 hep.capture_ids 的键，
#   每（集群×环境）分配独立 id，见 docs/08 §1.2a。本样例 = 实验室 default/default。

loadmodule "siptrace.so"
modparam("siptrace", "duplicate_uri", "sip:172.20.0.1:9060")
modparam("siptrace", "trace_on", 1)
modparam("siptrace", "hep_mode_on", 1)
modparam("siptrace", "hep_version", 3)
modparam("siptrace", "hep_capture_id", 1)
modparam("siptrace", "trace_to_database", 0)

# 路由挂点（示例，按实际 cfg 的路由块放置）：
# request_route 内：      sip_trace();
# onreply_route 内：      sip_trace();
