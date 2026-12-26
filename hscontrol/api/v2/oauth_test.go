package apiv2

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
)

// TestNarrowTagsRejectsMalformed asserts the token endpoint validates tag
// format at the trust boundary. An "all"-scope client may assign any tag, but a
// malformed tag (missing the "tag:" prefix) must still be rejected rather than
// flowing unvalidated into auth-key creation.
func TestNarrowTagsRejectsMalformed(t *testing.T) {
	all := &types.OAuthClient{Scopes: []string{"all"}}

	_, refused := narrowTags(nil, all, []string{"not-a-tag", "tag:anything"})
	assert.Equal(t, []string{"not-a-tag"}, refused)

	got, refused := narrowTags(nil, all, []string{"tag:anything"})
	assert.Empty(t, refused, "all scope may assign any well-formed tag")
	assert.Equal(t, []string{"tag:anything"}, got)
}
