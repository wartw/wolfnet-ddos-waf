package config

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Values 回傳補上預設值之後的所有設定，鍵名與設定檔相同。內容含有機密，不可直接送給瀏覽器。
func Values(c *Config) (map[string]any, error) {
	b, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	return out, yaml.Unmarshal(b, &out)
}

// Edit 修改設定檔的部分內容並回傳新的檔案內容，其餘欄位與註解都保留。
// changes 的鍵是以點分隔的位置，例如 syslog.allow；值為 nil 代表刪除，恢復成預設值。
// 這裡只負責改寫，呼叫端必須再以 Parse 驗證。
func Edit(b []byte, changes map[string]any) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("設定檔格式錯誤：%w", err)
	}
	if doc.Kind == 0 { // 空白檔案
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("設定檔的最外層必須是對照表")
	}
	keys := make([]string, 0, len(changes))
	for k := range changes {
		keys = append(keys, k)
	}
	slices.Sort(keys) // 新增欄位的順序固定，相同的修改會得到相同的檔案
	for _, k := range keys {
		if err := setNode(doc.Content[0], strings.Split(k, "."), changes[k]); err != nil {
			return nil, fmt.Errorf("%s：%w", k, err)
		}
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// setNode 在對照表 m 內依路徑設定或刪除一個值，沿途缺少的區段會自動建立。
func setNode(m *yaml.Node, path []string, v any) error {
	if m.Kind != yaml.MappingNode {
		return errors.New("設定檔的這個位置不是區段，無法修改")
	}
	at := -1
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == path[0] {
			at = i
			break
		}
	}
	if len(path) > 1 {
		if at < 0 {
			if v == nil {
				return nil
			}
			at = len(m.Content)
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
			unflow(m)
		}
		next := m.Content[at+1]
		if next.Kind == yaml.ScalarNode && next.Tag == "!!null" { // 只寫了區段名稱、沒有內容
			next.Kind, next.Tag, next.Value = yaml.MappingNode, "!!map", ""
		}
		return setNode(next, path[1:], v)
	}
	if v == nil {
		if at >= 0 {
			m.Content = slices.Delete(m.Content, at, at+2)
		}
		return nil
	}
	n := &yaml.Node{}
	if err := n.Encode(v); err != nil {
		return err
	}
	if n.Kind == yaml.SequenceNode && !slices.ContainsFunc(n.Content, func(x *yaml.Node) bool { return x.Kind != yaml.ScalarNode }) {
		n.Style = yaml.FlowStyle // 單純的清單寫成一行，與範本一致
	}
	if at < 0 {
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}, n)
		unflow(m)
		return nil
	}
	old := m.Content[at+1]
	n.HeadComment, n.LineComment, n.FootComment = old.HeadComment, old.LineComment, old.FootComment
	if n.Kind != yaml.ScalarNode && n.Style != yaml.FlowStyle && n.LineComment != "" {
		// 多行內容後面不能接同一行的註解，改放到鍵名上。
		m.Content[at].LineComment, n.LineComment = n.LineComment, ""
	}
	m.Content[at+1] = n
	return nil
}

// unflow 把空的 {} 改成一般寫法，新增的內容才容易閱讀。
func unflow(m *yaml.Node) {
	if len(m.Content) == 2 {
		m.Style = 0
	}
}
