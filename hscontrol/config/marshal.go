package config

import (
	"github.com/juanfont/headscale/hscontrol/types"
	"go.yaml.in/yaml/v4"
)

// Marshal renders cfg in the file format of ext: ".yaml", ".yml", ".json"
// or ".hujson", keyed as a file is, with secrets redacted: a secret shows
// only a file: reference, a URL no userinfo, a DNS provider only its name
// and file: references.
func Marshal(cfg *types.Config, ext string) ([]byte, error) {
	// koanf writes YAML with yaml v3, which emits a tab-led multi-line
	// string it cannot read back (yaml/go-yaml#383); v4 does not.
	if ext == ".yaml" || ext == ".yml" {
		return yaml.Marshal(plainMap(cfg, true))
	}

	parser, err := configParser(ext)
	if err != nil {
		return nil, err
	}

	return parser.Marshal(plainMap(cfg, true))
}
