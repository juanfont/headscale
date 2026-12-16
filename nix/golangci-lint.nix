# golangci-lint with the wrapform linter (tools/wrapform) built in, so
# `golangci-lint run` checks wraps and `--fix` applies the fixes. The plugin
# imports nothing golangci-lint does not already vendor.
{ golangci-lint }:
golangci-lint.overrideAttrs (old: {
  pname = "golangci-lint-wrapform";
  postPatch = (old.postPatch or "") + ''
    mkdir -p headscale/wrapform
    cp ${../tools/wrapform}/*.go headscale/wrapform/
    rm headscale/wrapform/*_test.go
    sed '/^\/\/go:build ignore$/d' ${./golangci-lint-wrapform.go} \
      > cmd/golangci-lint/plugin_wrapform.go
  '';
})
