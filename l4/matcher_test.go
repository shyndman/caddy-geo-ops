package l4_test

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/mholt/caddy-l4/layer4"
	"github.com/shyndman/caddy-geo-ops/app"
	"github.com/shyndman/caddy-geo-ops/l4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"
)

type (
	// fakeApp is a stand-in for *app.App that returns canned lookup data.
	fakeApp struct {
		data map[string]string
	}

	// stubConn is a minimal net.Conn whose RemoteAddr is controlled by tests.
	stubConn struct {
		remoteAddr net.Addr
	}
)

func (f fakeApp) LookupAll(netip.Addr) map[string]string { return f.data }

func (c stubConn) Read([]byte) (int, error)         { return 0, nil }
func (c stubConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c stubConn) Close() error                     { return nil }
func (c stubConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c stubConn) RemoteAddr() net.Addr             { return c.remoteAddr }
func (c stubConn) SetDeadline(time.Time) error      { return nil }
func (c stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c stubConn) SetWriteDeadline(time.Time) error { return nil }

func connWithRemoteAddr(t *testing.T, addr net.Addr) *layer4.Connection {
	t.Helper()

	return layer4.WrapConnection(stubConn{remoteAddr: addr}, nil, zaptest.NewLogger(t))
}

func TestUnmarshalCaddyfileBlock(t *testing.T) {
	t.Parallel()

	d := caddyfile.NewTestDispenser(`geo_ops {
		geoip2-country.country.iso_code US CA
		geoip2-city.city.names.en       London
	}`)

	var m l4.Matcher
	require.NoError(t, m.UnmarshalCaddyfile(d))

	want := map[string][]string{
		"geoip2-country.country.iso_code": {"US", "CA"},
		"geoip2-city.city.names.en":       {"London"},
	}
	assert.Equal(t, want, m.Conditions)
}

func TestUnmarshalCaddyfileInline(t *testing.T) {
	t.Parallel()

	d := caddyfile.NewTestDispenser(`geo_ops geoip2-country.country.iso_code US CA`)

	var m l4.Matcher
	require.NoError(t, m.UnmarshalCaddyfile(d))

	assert.Equal(t, []string{"US", "CA"}, m.Conditions["geoip2-country.country.iso_code"])
}

func TestUnmarshalCaddyfileErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
	}{
		{
			name: "block field with no values",
			input: `geo_ops {
				geoip2-country.country.iso_code
			}`,
		},
		{
			name:  "inline with only field name",
			input: `geo_ops geoip2-country.country.iso_code`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var m l4.Matcher
			require.Error(t, m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tc.input)))
		})
	}
}

func TestParseCaddyfileNestedMatcherSet(t *testing.T) {
	t.Parallel()

	d := caddyfile.NewTestDispenser(`@us {
		geo_ops {
			geoip2-country.country.iso_code US CA
		}
	}`)

	require.True(t, d.Next())

	matcherSet, err := layer4.ParseCaddyfileNestedMatcherSet(d)
	require.NoError(t, err)
	assert.Contains(t, matcherSet, "geo_ops")
}

func TestValidate(t *testing.T) {
	t.Parallel()

	var empty l4.Matcher
	require.Error(t, empty.Validate())

	configured := l4.Matcher{Conditions: map[string][]string{"x": {"y"}}}
	require.NoError(t, configured.Validate())
}

func TestMatch(t *testing.T) {
	t.Parallel()

	ipv4Addr := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("81.2.69.142:54321"))
	ipv6Addr := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:54321"))
	unixAddr := &net.UnixAddr{Name: "/tmp/caddy.sock", Net: "unix"}

	lookup := fakeApp{data: map[string]string{
		"geo.geoip2-country.country.iso_code": "US",
		"geo.geoip2-city.city.names.en":       "London",
	}}

	cases := []struct {
		remoteAddr net.Addr
		conditions map[string][]string
		name       string
		want       bool
	}{
		{
			name:       "all conditions satisfied (IPv4)",
			remoteAddr: ipv4Addr,
			conditions: map[string][]string{
				"geoip2-country.country.iso_code": {"US", "CA"},
				"geoip2-city.city.names.en":       {"London"},
			},
			want: true,
		},
		{
			name:       "all conditions satisfied (IPv6)",
			remoteAddr: ipv6Addr,
			conditions: map[string][]string{"geoip2-country.country.iso_code": {"US"}},
			want:       true,
		},
		{
			name:       "value not in allowed list",
			remoteAddr: ipv4Addr,
			conditions: map[string][]string{"geoip2-country.country.iso_code": {"GB", "FR"}},
			want:       false,
		},
		{
			name:       "field absent from lookup data",
			remoteAddr: ipv4Addr,
			conditions: map[string][]string{"geoip2-country.country.is_in_european_union": {"true"}},
			want:       false,
		},
		{
			name:       "one of several conditions fails",
			remoteAddr: ipv4Addr,
			conditions: map[string][]string{
				"geoip2-country.country.iso_code": {"US"},
				"geoip2-city.city.names.en":       {"Paris"},
			},
			want: false,
		},
		{
			name:       "non-IP remote address (unix socket)",
			remoteAddr: unixAddr,
			conditions: map[string][]string{"geoip2-country.country.iso_code": {"US"}},
			want:       false,
		},
		{
			name:       "nil remote address",
			remoteAddr: nil,
			conditions: map[string][]string{"geoip2-country.country.iso_code": {"US"}},
			want:       false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := l4.NewTestMatcher(zaptest.NewLogger(t), tc.conditions, lookup)

			got, err := m.Match(connWithRemoteAddr(t, tc.remoteAddr))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCaddyModuleID(t *testing.T) {
	t.Parallel()

	// matcher.go hard-codes this ID as a literal (moduledoc scanner requirement);
	// assert it still tracks app.AppID so a namespace rename can't silently drift.
	assert.Equal(t, "layer4.matchers."+app.AppID, string(new(l4.Matcher).CaddyModule().ID))
}
