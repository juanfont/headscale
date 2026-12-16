package dns

import (
	"context"
	"sync"

	"github.com/libdns/libdns"
	"github.com/libdns/route53"
)

// route53Provider is the Amazon Route 53 provider. It exposes only the
// text settings of route53.Provider, which also has numbers, durations
// and booleans that the file: placeholders cannot stand in for (see
// TestProviderSettingKinds); those keep their defaults.
//
// hosted_zone_id is left out on purpose: it pins every write to one
// zone, while node certificates and headscale's own certificate may live
// in different zones. The zone is looked up by name instead.
//
// Credentials not set here come from the AWS SDK's default chain: the
// AWS_* environment variables, the shared files under ~/.aws, or an
// instance or task role.
type route53Provider struct {
	Region          string `json:"region,omitempty"`
	Profile         string `json:"profile,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`

	once     sync.Once
	provider *route53.Provider
}

func (p *route53Provider) get() *route53.Provider {
	p.once.Do(func() {
		p.provider = &route53.Provider{
			Region:          p.Region,
			Profile:         p.Profile,
			AccessKeyId:     p.AccessKeyID,
			SecretAccessKey: p.SecretAccessKey,
			SessionToken:    p.SessionToken,
		}
	})

	return p.provider
}

func (p *route53Provider) AppendRecords(
	ctx context.Context,
	zone string,
	records []libdns.Record,
) ([]libdns.Record, error) {
	return p.get().AppendRecords(ctx, zone, records)
}

func (p *route53Provider) DeleteRecords(
	ctx context.Context,
	zone string,
	records []libdns.Record,
) ([]libdns.Record, error) {
	return p.get().DeleteRecords(ctx, zone, records)
}
