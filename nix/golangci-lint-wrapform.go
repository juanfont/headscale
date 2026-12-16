//go:build ignore

// Registers tools/wrapform as the wrapform linter. nix/golangci-lint.nix
// copies this file into golangci-lint's source; Headscale never builds it,
// so its go.mod needs no plugin dependency.
package main

import (
	"github.com/golangci/golangci-lint/v2/headscale/wrapform"
	"github.com/golangci/plugin-module-register/register"
	"golang.org/x/tools/go/analysis"
)

func init() { register.Plugin("wrapform", newWrapform) }

type wrapformSettings struct {
	MaxLen int `json:"max-len"`
}

type wrapformPlugin struct{ s wrapformSettings }

func newWrapform(conf any) (register.LinterPlugin, error) {
	s, err := register.DecodeSettings[wrapformSettings](conf)
	if err != nil {
		return nil, err
	}

	return &wrapformPlugin{s: s}, nil
}

func (p *wrapformPlugin) BuildAnalyzers() ([]*analysis.Analyzer, error) {
	return []*analysis.Analyzer{wrapform.NewAnalyzer(p.s.MaxLen)}, nil
}

func (p *wrapformPlugin) GetLoadMode() string { return register.LoadModeTypesInfo }
