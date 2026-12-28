package config

import "path/filepath"

// EDR 是主機代理伺服器端的設定。主機、監看路徑與隔離都在管理介面操作。
type EDR struct {
	Enabled   bool   `yaml:"enabled"`
	Listen    string `yaml:"listen"`     // 代理連入的位址；受保護的主機必須連得到
	MaxAgents int    `yaml:"max_agents"` // 主機數量上限
	Packages  string `yaml:"packages"`   // 放置代理安裝檔的目錄，供主機下載
}

// applyXDRDefaults 補上主機代理的預設值。
func (c *Config) applyXDRDefaults() {
	def(&c.EDR.Listen, ":9444")
	def(&c.EDR.MaxAgents, 500)
	def(&c.EDR.Packages, "/usr/local/share/scrubd/agents")
}

// validateEDR 檢查主機代理的設定。
func (c *Config) validateEDR(bad func(string, ...any)) {
	if !c.EDR.Enabled {
		return
	}
	checkListen("edr.listen", c.EDR.Listen, bad)
	if c.EDR.MaxAgents < 1 || c.EDR.MaxAgents > 10000 {
		bad("edr.max_agents 必須介於 1 與 10000")
	}
	if !filepath.IsAbs(c.EDR.Packages) {
		bad("edr.packages 必須是絕對路徑")
	}
}
