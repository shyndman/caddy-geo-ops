// Package l4 implements the layer4.matchers.geo_ops connection matcher for
// caddy-l4. It matches when the connection's remote IP geo fields satisfy a
// set of field/allowed-values conditions backed by the shared geo_ops app.
package l4

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/mholt/caddy-l4/layer4"
	"github.com/shyndman/caddy-geo-ops/app"
	"go.uber.org/zap"
)

type (
	// geoLookuper is the slice of the geo_ops app the matcher depends on. It is
	// an interface (satisfied by *app.App) so Match can be unit-tested with a
	// fake lookup source.
	geoLookuper interface {
		LookupAll(addr netip.Addr) map[string]string
	}

	// Matcher matches Layer 4 connections by geo field values.
	Matcher struct {
		// Conditions maps a field path — the placeholder key without the leading
		// "geo." root, e.g. "geoip2-country.country.iso_code" — to the allowed
		// values. The connection matches when, for every condition, the remote
		// IP's looked-up value equals one of the listed values (AND across fields,
		// OR within each field's values).
		Conditions map[string][]string `json:"conditions,omitempty"`

		app    geoLookuper
		logger *zap.Logger
	}
)

const (
	placeholderPrefix = "geo."
	minInlineArgs     = 2
)

var (
	_ caddy.Module          = (*Matcher)(nil)
	_ caddy.Provisioner     = (*Matcher)(nil)
	_ caddy.Validator       = (*Matcher)(nil)
	_ caddyfile.Unmarshaler = (*Matcher)(nil)
	_ layer4.ConnMatcher    = (*Matcher)(nil)

	errMatcherMinConditions = errors.New("geo_ops matcher requires at least one condition")
	errWrongAppType         = errors.New("wrong app type")
)

func init() {
	caddy.RegisterModule(new(Matcher))
}

// CaddyModule returns the Caddy module information.
func (*Matcher) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		// Must be a static string literal ("layer4.matchers." + app.AppID), not a
		// concatenation: caddyserver.com's moduledoc scanner reads this field via
		// AST and only accepts a literal.
		ID:  "layer4.matchers.geo_ops",
		New: func() caddy.Module { return new(Matcher) },
	}
}

// Provision fetches the shared geo_ops app.
func (m *Matcher) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger()

	a, err := ctx.App(app.AppID)
	if err != nil {
		return fmt.Errorf("load %s app: %w", app.AppID, err)
	}

	geoApp, ok := a.(*app.App)
	if !ok {
		return fmt.Errorf("%w for %s (expected: %T)", errWrongAppType, app.AppID, (*app.App)(nil))
	}

	m.app = geoApp

	return nil
}

// Validate ensures at least one condition is configured.
func (m *Matcher) Validate() error {
	if len(m.Conditions) == 0 {
		return errMatcherMinConditions
	}

	return nil
}

// Match reports whether the connection's remote IP geo data satisfies every
// condition. A connection with no resolvable remote IP does not match.
func (m *Matcher) Match(cx *layer4.Connection) (bool, error) {
	addr, ok := remoteIP(cx)
	if !ok {
		if ce := m.logger.Check(zap.DebugLevel, "no remote IP available; not matching"); ce != nil {
			ce.Write()
		}

		return false, nil
	}

	data := m.app.LookupAll(addr)

	for field, allowed := range m.Conditions {
		got, found := data[placeholderPrefix+field]
		if !found || !slices.Contains(allowed, got) {
			if ce := m.logger.Check(zap.DebugLevel, "geo condition not satisfied"); ce != nil {
				ce.Write(
					geoField(field),
					allowedValues(allowed),
					gotValue(got),
					foundField(found),
				)
			}

			return false, nil
		}
	}

	if ce := m.logger.Check(zap.DebugLevel, "geo conditions satisfied"); ce != nil {
		ce.Write(ipField(addr))
	}

	return true, nil
}

// UnmarshalCaddyfile parses the matcher block or inline form:
//
//	@geo {
//	    geo_ops {
//	        geoip2-country.country.iso_code US CA
//	        geoip2-city.city.names.en       London
//	    }
//	}
//
// Or inline:
//
//	@geo {
//	    geo_ops geoip2-country.country.iso_code US CA
//	}
func (m *Matcher) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if m.Conditions == nil {
		m.Conditions = make(map[string][]string)
	}

	for d.Next() {
		// Inline form: geo_ops <field> <value...>
		if args := d.RemainingArgs(); len(args) > 0 {
			if len(args) < minInlineArgs {
				return fmt.Errorf("geo_ops matcher requires at least two arguments: %w", d.ArgErr())
			}

			m.Conditions[args[0]] = append(m.Conditions[args[0]], args[1:]...)
		}

		for nesting := d.Nesting(); d.NextBlock(nesting); {
			field := d.Val()

			values := d.RemainingArgs()
			if len(values) == 0 {
				return fmt.Errorf("geo_ops matcher field %s requires at least one value: %w", field, d.ArgErr())
			}

			m.Conditions[field] = append(m.Conditions[field], values...)
		}
	}

	return nil
}

func remoteIP(cx *layer4.Connection) (netip.Addr, bool) {
	remoteAddr := cx.RemoteAddr()
	if remoteAddr == nil {
		return netip.Addr{}, false
	}

	raw := remoteAddr.String()

	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}

	return addr, true
}

func ipField(addr netip.Addr) zap.Field {
	return zap.Stringer("ip", addr)
}

func geoField(name string) zap.Field {
	return zap.String("field", name)
}

func allowedValues(values []string) zap.Field {
	return zap.Strings("allowed", values)
}

func gotValue(value string) zap.Field {
	return zap.String("got", value)
}

func foundField(found bool) zap.Field {
	return zap.Bool("found", found)
}
