package settings

import (
	"reflect"
	"strings"
	"testing"

	"scrubd/internal/config"
)

// leaves 列出設定檔結構中所有欄位的位置；清單內的結構只列到清單本身。
func leaves(t reflect.Type, prefix string, out map[string]reflect.Type) {
	for i := range t.NumField() {
		f := t.Field(i)
		name := prefix + strings.Split(f.Tag.Get("yaml"), ",")[0]
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			leaves(ft, name+".", out)
		} else {
			out[name] = ft
		}
	}
}

// TestSchemaComplete 確認每一項設定都能在介面修改，或明確寫出不提供的原因；也找出拼錯的位置。
func TestSchemaComplete(t *testing.T) {
	all, seen := map[string]reflect.Type{}, map[string]bool{}
	leaves(reflect.TypeFor[config.Config](), "", all)
	for _, s := range Schema {
		for _, f := range s.Fields {
			for _, k := range []string{f.Key, f.KeyFile} {
				if k == "" {
					continue
				}
				if all[k] == nil || seen[k] {
					t.Errorf("%s 不存在或重複", k)
				}
				seen[k] = true
			}
			if f.Type != Objects || all[f.Key] == nil {
				continue
			}
			item := map[string]reflect.Type{}
			leaves(all[f.Key].Elem(), "", item)
			for _, x := range f.Item {
				if item[x.Key] == nil {
					t.Errorf("%s 沒有欄位 %s", f.Key, x.Key)
				}
				delete(item, x.Key)
			}
			for k := range item {
				t.Errorf("%s 的 %s 沒有列在介面", f.Key, k)
			}
		}
		if s.Switch != "" && s.Fields[0].Key != s.Switch {
			t.Errorf("%s 的開關必須是第一個欄位", s.ID)
		}
	}
	for k := range all {
		hidden := false
		for h := range Hidden {
			hidden = hidden || k == h || strings.HasSuffix(h, ".") && strings.HasPrefix(k, h)
		}
		if seen[k] == hidden {
			t.Errorf("設定 %s：必須列在介面，或在 Hidden 寫明原因（只能擇一）", k)
		}
	}
}
