package dns

import (
	"context"
	"errors"
	"sync"

	"github.com/libdns/libdns"
	"github.com/libdns/transip"
)

var errTransIPKey = errors.New("transip private_key is not a PKCS#8 RSA key")

// transIP is the TransIP provider with only its credentials as settings.
// Most of the settings left out are numbers, switches or lists, which a
// setting here cannot be, and client_control_mode can make every change
// replace the whole zone.
type transIP struct {
	Login      string `json:"login"`
	PrivateKey string `json:"private_key"`

	once     sync.Once
	provider *transip.Provider
}

func (p *transIP) client() *transip.Provider {
	p.once.Do(func() {
		p.provider = &transip.Provider{
			AuthLogin:  p.Login,
			PrivateKey: p.PrivateKey,
			// The default keeps API tokens in a file under os.TempDir.
			TokenStorage: "memory",
		}
	})

	return p.provider
}

func (p *transIP) AppendRecords(
	ctx context.Context,
	zone string,
	recs []libdns.Record,
) ([]libdns.Record, error) {
	return p.client().AppendRecords(ctx, zone, recs)
}

func (p *transIP) DeleteRecords(
	ctx context.Context,
	zone string,
	recs []libdns.Record,
) ([]libdns.Record, error) {
	return p.client().DeleteRecords(ctx, zone, recs)
}

// validate reports at startup a key that would only fail at the first
// certificate. The cause is left out, as it may quote the key.
func (p *transIP) validate(unread map[string]bool) error {
	if unread[p.PrivateKey] {
		return nil
	}

	_, err := p.client().GetPrivateKey()
	if err != nil {
		return errTransIPKey
	}

	return nil
}
