// 采集覆盖面：全链路组件里哪些部署了采集点、本次诊断实际观测到哪些。
// 无法采集全链路时（生产常见），结论必须显式声明覆盖范围——
// “已采集段正常/异常；未采集段不在判定范围”，而不是含糊的“未发现故障”。

package topology

import (
	"strconv"
	"strings"

	"siptrace/internal/config"
)

// Coverage 是一次诊断的采集覆盖面。
type Coverage struct {
	Expected   []string `json:"expected"`   // 拓扑组件全集（server.yaml components）
	Collecting []string `json:"collecting"` // 已部署且注册的采集组件
	Observed   []string `json:"observed"`   // 本次通话实际有观测的采集点
	Missing    []string `json:"missing"`     // 拓扑内未部署采集的组件
	Text       string   `json:"text"`        // 人读结论（UI/根因摘要共用）
}

// BuildCoverage 计算覆盖面。components 是拓扑全集，agents 是已注册的
// agent_id（应与组件名同约定），observed 是本次通话观测到的 hop 集合
// （可为空：例如该通话没走到某些采集点）。
func BuildCoverage(components []config.Component, agents []string, observed []string) Coverage {
	expected := make([]string, 0, len(components))
	for _, c := range components {
		if c.Name != "" {
			expected = append(expected, c.Name)
		}
	}
	expSet := setOf(expected)
	collecting := make([]string, 0, len(agents))
	for _, a := range agents {
		if expSet[a] {
			collecting = append(collecting, a)
		}
	}
	seen := make([]string, 0, len(observed))
	for _, o := range observed {
		if expSet[o] && !contains(seen, o) {
			seen = append(seen, o)
		}
	}
	missing := make([]string, 0)
	for _, e := range expected {
		if !contains(collecting, e) {
			missing = append(missing, e)
		}
	}
	cov := Coverage{Expected: expected, Collecting: collecting, Observed: seen, Missing: missing}
	cov.Text = coverageText(len(expected), collecting, missing)
	return cov
}

// coverageText 生成覆盖面结论文本：
// 全覆盖 → “全链路 N 个组件均已采集”；
// 部分覆盖 → “采集覆盖 X/N（已采集：…）；未采集：…——结论仅覆盖已采集段”。
func coverageText(total int, collecting, missing []string) string {
	if len(missing) == 0 {
		if total == 0 {
			return ""
		}
		return "全链路 " + strconv.Itoa(total) + " 个组件均已采集"
	}
	return "采集覆盖 " + strconv.Itoa(len(collecting)) + "/" + strconv.Itoa(total) +
		"（已采集：" + strings.Join(collecting, "、") + "）；未采集：" + strings.Join(missing, "、") +
		"——结论仅覆盖已采集段"
}

// UncoveredNote 是收尾根因摘要的附加说明（无问题结论且覆盖不全时使用）：
// “已采集段未发现故障；未采集段不在判定范围”。
func (c Coverage) UncoveredNote() string {
	if len(c.Missing) == 0 {
		return ""
	}
	return "已采集段（" + strconv.Itoa(len(c.Collecting)) + " 个组件）未发现故障；" +
		"未采集段（" + strings.Join(c.Missing, "、") + "）不在判定范围"
}

func setOf(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}
