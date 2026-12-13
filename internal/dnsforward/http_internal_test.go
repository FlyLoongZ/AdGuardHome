package dnsforward

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtest"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/httphdr"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TODO(e.burkov):  Use the better approach to testdata with a separate
// directory for each test, and a separate file for each subtest.  See the
// [configmigrate] package.

// emptySysResolvers is an empty [SystemResolvers] implementation that always
// returns nil.
type emptySysResolvers struct{}

// Addrs implements the aghnet.SystemResolvers interface for emptySysResolvers.
func (emptySysResolvers) Addrs() (addrs []netip.AddrPort) {
	return nil
}

// loadTestData loads the test data from the file with the given name into
// cases.
func loadTestData(tb testing.TB, casesFileName string, cases any) {
	tb.Helper()

	var f *os.File
	f, err := os.Open(filepath.Join("testdata", casesFileName))
	require.NoError(tb, err)
	testutil.CleanupAndRequireSuccess(tb, f.Close)

	err = json.NewDecoder(f).Decode(cases)
	require.NoError(tb, err)
}

const (
	jsonExt = ".json"

	// testBlockedRespTTL is the TTL for blocked responses to use in tests.
	testBlockedRespTTL = 10
)

func TestDNSForwardHTTP_handleGetConfig(t *testing.T) {
	filterConf := &filtering.Config{
		ProtectionEnabled:     true,
		BlockingMode:          filtering.BlockingModeDefault,
		BlockedResponseTTL:    testBlockedRespTTL,
		SafeBrowsingEnabled:   true,
		SafeBrowsingCacheSize: 1000,
		SafeSearchConf:        filtering.SafeSearchConfig{Enabled: true},
		SafeSearchCacheSize:   1000,
		ParentalCacheSize:     1000,
		CacheTime:             30,
	}
	forwardConf := ServerConfig{
		UDPListenAddrs:         []*net.UDPAddr{},
		TCPListenAddrs:         []*net.TCPAddr{},
		TLSConf:                &TLSConfig{},
		UpstreamDNS:            []string{"114.114.114.114:53", "223.5.5.5:53"},
		FallbackDNS:            []string{"9.9.9.10"},
		RatelimitSubnetLenIPv4: 24,
		RatelimitSubnetLenIPv6: 56,
		UpstreamMode:           proxy.UpstreamModeLoadBalance,
		EDNSClientSubnet:       &EDNSClientSubnet{Enabled: false},
		ClientsContainer:       EmptyClientsContainer{},
		ConfModifier:           agh.EmptyConfigModifier{},
		ServePlainDNS:          true,
	}
	s := createTestServer(t, filterConf, forwardConf, testTLSManager)
	s.sysResolvers = &emptySysResolvers{}

	require.NoError(t, s.Start(testutil.ContextWithTimeout(t, testTimeout)))
	testutil.CleanupAndRequireSuccess(t, func() (err error) {
		return s.Stop(testutil.ContextWithTimeout(t, testTimeout))
	})

	defaultConf := s.conf

	w := httptest.NewRecorder()

	testCases := []struct {
		conf func() ServerConfig
		name string
	}{{
		conf: func() ServerConfig {
			return defaultConf
		},
		name: "all_right",
	}, {
		conf: func() ServerConfig {
			conf := defaultConf
			conf.UpstreamMode = proxy.UpstreamModeFastestAddr

			return conf
		},
		name: "fastest_addr",
	}, {
		conf: func() ServerConfig {
			conf := defaultConf
			conf.UpstreamMode = proxy.UpstreamModeParallel

			return conf
		},
		name: "parallel",
	}}

	var data map[string]json.RawMessage
	loadTestData(t, t.Name()+jsonExt, &data)

	for _, tc := range testCases {
		caseWant, ok := data[tc.name]
		require.True(t, ok)

		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(w.Body.Reset)

			s.conf = tc.conf()
			s.handleGetConfig(w, httptest.NewRequest(http.MethodGet, "/", nil))

			var got map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))

			cType := w.Header().Get(httphdr.ContentType)
			assert.Equal(t, aghhttp.HdrValApplicationJSON, cType)

			wantMap := map[string]any{}
			require.NoError(t, json.Unmarshal(caseWant, &wantMap))
			assert.Equal(t, wantMap, got)
		})
	}

	t.Run("excludes_upstream_sources_field", func(t *testing.T) {
		s.conf = defaultConf
		w.Body.Reset()
		s.handleGetConfig(w, httptest.NewRequest(http.MethodGet, "/", nil))

		var got map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		assert.NotContains(t, got, "upstream_dns_sources")
	})
}

func TestDNSForwardHTTP_handleSetConfig(t *testing.T) {
	filterConf := &filtering.Config{
		ProtectionEnabled:     true,
		BlockingMode:          filtering.BlockingModeDefault,
		BlockedResponseTTL:    testBlockedRespTTL,
		SafeBrowsingEnabled:   true,
		SafeBrowsingCacheSize: 1000,
		SafeSearchConf:        filtering.SafeSearchConfig{Enabled: true},
		SafeSearchCacheSize:   1000,
		ParentalCacheSize:     1000,
		CacheTime:             30,
	}
	forwardConf := ServerConfig{
		UDPListenAddrs:         []*net.UDPAddr{},
		TCPListenAddrs:         []*net.TCPAddr{},
		TLSConf:                &TLSConfig{},
		UpstreamDNS:            []string{"114.114.114.114:53", "223.5.5.5:53"},
		RatelimitSubnetLenIPv4: 24,
		RatelimitSubnetLenIPv6: 56,
		UpstreamMode:           proxy.UpstreamModeLoadBalance,
		EDNSClientSubnet:       &EDNSClientSubnet{Enabled: false},
		ClientsContainer:       EmptyClientsContainer{},
		ConfModifier:           agh.EmptyConfigModifier{},
		ServePlainDNS:          true,
	}
	s := createTestServer(t, filterConf, forwardConf, testTLSManager)
	s.sysResolvers = &emptySysResolvers{}

	defaultConf := s.conf

	err := s.Start(testutil.ContextWithTimeout(t, testTimeout))
	assert.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, func() (err error) {
		return s.Stop(testutil.ContextWithTimeout(t, testTimeout))
	})

	w := httptest.NewRecorder()

	testCases := []struct {
		name    string
		wantSet string
	}{{
		name:    "upstream_dns",
		wantSet: "",
	}, {
		name:    "bootstraps",
		wantSet: "",
	}, {
		name:    "blocking_mode_good",
		wantSet: "",
	}, {
		name:    "blocking_mode_noerror",
		wantSet: "",
	}, {
		name: "blocking_mode_bad",
		wantSet: "validating dns config: " +
			"blocking_ipv4 must be valid ipv4 on custom_ip blocking_mode",
	}, {
		name:    "ratelimit",
		wantSet: "",
	}, {
		name:    "ratelimit_subnet_len",
		wantSet: "",
	}, {
		name:    "ratelimit_whitelist_not_ip",
		wantSet: `decoding request: ParseAddr("not.ip"): unexpected character (at "not.ip")`,
	}, {
		name:    "edns_cs_enabled",
		wantSet: "",
	}, {
		name:    "edns_cs_use_custom",
		wantSet: "",
	}, {
		name:    "edns_cs_use_custom_bad_ip",
		wantSet: "decoding request: ParseAddr(\"bad.ip\"): unexpected character (at \"bad.ip\")",
	}, {
		name:    "dnssec_enabled",
		wantSet: "",
	}, {
		name:    "cache_size",
		wantSet: "",
	}, {
		name:    "cache_enabled",
		wantSet: "",
	}, {
		name:    "upstream_mode_parallel",
		wantSet: "",
	}, {
		name:    "upstream_mode_fastest_addr",
		wantSet: "",
	}, {
		name: "upstream_dns_bad",
		wantSet: `validating dns config: upstream servers: parsing error at index 0: ` +
			`cannot prepare the upstream: invalid address !!!: bad domain name "!!!": ` +
			`bad top-level domain name label "!!!": bad top-level domain name label rune '!'`,
	}, {
		name: "bootstraps_bad",
		wantSet: `validating dns config: checking bootstrap a: not a bootstrap: ParseAddr("a"): ` +
			`unable to parse IP`,
	}, {
		name:    "cache_bad_ttl",
		wantSet: `validating dns config: cache_ttl_min must be less than or equal to cache_ttl_max`,
	}, {
		name:    "upstream_mode_bad",
		wantSet: `validating dns config: upstream_mode: incorrect value "somethingelse"`,
	}, {
		name:    "local_ptr_upstreams_good",
		wantSet: "",
	}, {
		name: "local_ptr_upstreams_bad",
		wantSet: `validating dns config: private upstream servers: ` +
			`bad arpa domain name "non.arpa": not a reversed ip network`,
	}, {
		name:    "local_ptr_upstreams_null",
		wantSet: "",
	}, {
		name:    "fallbacks",
		wantSet: "",
	}, {
		name:    "blocked_response_ttl",
		wantSet: "",
	}, {
		name:    "multiple_domain_specific_upstreams",
		wantSet: "",
	}}

	var data map[string]struct {
		Req  json.RawMessage `json:"req"`
		Want json.RawMessage `json:"want"`
	}

	testData := t.Name() + jsonExt
	loadTestData(t, testData, &data)

	for _, tc := range testCases {
		// NOTE:  Do not use require.Contains, because the size of the data
		// prevents it from printing a meaningful error message.
		caseData, ok := data[tc.name]
		require.Truef(t, ok, "%q does not contain test data for test case %s", testData, tc.name)

		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() {
				s.dnsFilter.SetBlockingMode(
					filtering.BlockingModeDefault,
					netip.Addr{},
					netip.Addr{},
				)
				s.conf = defaultConf
				s.conf.Config.EDNSClientSubnet = &EDNSClientSubnet{}
				s.dnsFilter.SetBlockedResponseTTL(testBlockedRespTTL)
			})

			rBody := io.NopCloser(bytes.NewReader(caseData.Req))
			var r *http.Request
			r, err = http.NewRequest(http.MethodPost, "http://example.com", rBody)
			require.NoError(t, err)

			s.handleSetConfig(w, r)
			assert.Equal(t, tc.wantSet, strings.TrimSuffix(w.Body.String(), "\n"))
			w.Body.Reset()

			s.handleGetConfig(w, httptest.NewRequest(http.MethodGet, "/", nil))

			var got map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
			delete(got, "upstream_dns_sources")

			wantMap := map[string]any{}
			require.NoError(t, json.Unmarshal(caseData.Want, &wantMap))
			assert.Equal(t, wantMap, got)
			w.Body.Reset()
		})
	}

}

// newLocalUpstreamListener creates a local upstream listener and returns its
// address.  The listener is started in a separate goroutine and stopped when
// the tb's test is finished.
func newLocalUpstreamListener(tb testing.TB, port uint16, h dns.Handler) (real netip.AddrPort) {
	tb.Helper()

	startCh := make(chan struct{})
	upsSrv := &dns.Server{
		Addr:              netip.AddrPortFrom(netutil.IPv4Localhost(), port).String(),
		Net:               "tcp",
		Handler:           h,
		NotifyStartedFunc: func() { close(startCh) },
	}

	pt := testutil.NewPanicT(tb)
	go func() {
		err := upsSrv.ListenAndServe()
		require.NoError(pt, err)
	}()

	<-startCh
	testutil.CleanupAndRequireSuccess(tb, upsSrv.Shutdown)

	return testutil.RequireTypeAssert[*net.TCPAddr](tb, upsSrv.Listener.Addr()).AddrPort()
}

func TestServer_HandleTestUpstreamDNS(t *testing.T) {
	hdlr := dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		err := w.WriteMsg(new(dns.Msg).SetReply(m))
		require.NoError(testutil.NewPanicT(t), err)
	})

	ups := (&url.URL{
		Scheme: "tcp",
		Host:   newLocalUpstreamListener(t, 0, hdlr).String(),
	}).String()

	const (
		upsTimeout = 100 * time.Millisecond

		hostsFileName = "hosts"
		upstreamHost  = "custom.localhost"
	)

	hostsListener := newLocalUpstreamListener(t, 0, hdlr)
	hostsUps := (&url.URL{
		Scheme: "tcp",
		Host:   netutil.JoinHostPort(upstreamHost, hostsListener.Port()),
	}).String()

	watcher := aghtest.NewFSWatcher()
	watcher.OnEvents = func() (e <-chan struct{}) { return nil }
	watcher.OnAdd = func(_ string) (err error) { return nil }
	watcher.OnShutdown = func(_ context.Context) (err error) { return nil }

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	hc, err := aghnet.NewHostsContainer(
		ctx,
		testLogger,
		fstest.MapFS{
			hostsFileName: &fstest.MapFile{
				Data: []byte(hostsListener.Addr().String() + " " + upstreamHost),
			},
		},
		watcher,
		hostsFileName,
	)
	require.NoError(t, err)

	srv := createTestServer(
		t,
		&filtering.Config{
			BlockingMode: filtering.BlockingModeDefault,
			EtcHosts:     hc,
		},
		ServerConfig{
			UDPListenAddrs:   []*net.UDPAddr{{}},
			TCPListenAddrs:   []*net.TCPAddr{{}},
			UpstreamTimeout:  upsTimeout,
			TLSConf:          &TLSConfig{},
			UpstreamMode:     proxy.UpstreamModeLoadBalance,
			EDNSClientSubnet: &EDNSClientSubnet{Enabled: false},
			ClientsContainer: EmptyClientsContainer{},
			ServePlainDNS:    true,
		},
		testTLSManager,
	)
	srv.etcHosts = upstream.NewHostsResolver(hc)
	startDeferStop(t, srv)

	testCases := []struct {
		body     map[string]any
		wantResp map[string]any
		name     string
	}{{
		body: map[string]any{
			"upstream_dns": []string{hostsUps},
		},
		wantResp: map[string]any{
			"general": map[string]any{
				hostsUps: "OK",
			},
		},
		name: "etc_hosts",
	}, {
		body: map[string]any{
			"upstream_dns": []string{ups, "#this.is.comment"},
		},
		wantResp: map[string]any{
			"general": map[string]any{
				ups: "OK",
			},
		},
		name: "comment_mix",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var reqBody []byte
			reqBody, err = json.Marshal(tc.body)
			require.NoError(t, err)

			w := httptest.NewRecorder()

			var r *http.Request
			r, err = http.NewRequest(http.MethodPost, "", bytes.NewReader(reqBody))
			require.NoError(t, err)

			srv.handleTestUpstreamDNS(w, r)
			require.Equal(t, http.StatusOK, w.Code)

			resp := map[string]any{}
			err = json.NewDecoder(w.Body).Decode(&resp)
			require.NoError(t, err)

			assert.Equal(t, tc.wantResp, resp)
		})
	}

	t.Run("timeout", func(t *testing.T) {
		pt := testutil.NewPanicT(t)
		slowHandler := dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
			time.Sleep(upsTimeout * 2)
			writeErr := w.WriteMsg(new(dns.Msg).SetReply(m))
			require.NoError(pt, writeErr)
		})
		sleepyUps := (&url.URL{
			Scheme: "tcp",
			Host:   newLocalUpstreamListener(t, 0, slowHandler).String(),
		}).String()

		req := map[string]any{
			"upstream_dns": []string{sleepyUps},
		}

		var reqBody []byte
		reqBody, err = json.Marshal(req)
		require.NoError(t, err)

		w := httptest.NewRecorder()

		var r *http.Request
		r, err = http.NewRequest(http.MethodPost, "", bytes.NewReader(reqBody))
		require.NoError(t, err)

		srv.handleTestUpstreamDNS(w, r)
		require.Equal(t, http.StatusOK, w.Code)

		resp := map[string]any{}
		err = json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)

		general, ok := resp["general"].(map[string]any)
		require.True(t, ok)

		require.Contains(t, general, sleepyUps)
		sleepyRes := testutil.RequireTypeAssert[string](t, general[sleepyUps])

		assert.True(t, strings.HasSuffix(sleepyRes, "i/o timeout"))
	})
}

func TestServer_UpstreamSourcesHTTP(t *testing.T) {
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	localSrcPath := filepath.Join(tmpDir, "upstreams.txt")
	err := os.WriteFile(localSrcPath, []byte("[/example.org/]1.1.1.1\n#comment\n"), 0o644)
	require.NoError(t, err)

	srv := createTestServer(t, &filtering.Config{
		FilteringEnabled: true,
		BlockingMode:     filtering.BlockingModeDefault,
		DataDir:          filepath.Join(tmpDir, "data"),
		SafeFSPatterns:   []string{filepath.Join(tmpDir, "*")},
	}, ServerConfig{
		Config: Config{
			UpstreamDNS:      []string{"114.114.114.114:53"},
			UpstreamMode:     proxy.UpstreamModeLoadBalance,
			EDNSClientSubnet: &EDNSClientSubnet{},
			ClientsContainer: EmptyClientsContainer{},
		},
		TLSConf:        &TLSConfig{},
		ConfModifier:   agh.EmptyConfigModifier{},
		ServePlainDNS:  true,
		UDPListenAddrs: []*net.UDPAddr{},
		TCPListenAddrs: []*net.TCPAddr{},
	}, testTLSManager)

	reqBody := func(v any) io.ReadCloser {
		b, e := json.Marshal(v)
		require.NoError(t, e)

		return io.NopCloser(bytes.NewReader(b))
	}

	t.Run("add_and_status", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/add_url", reqBody(map[string]string{
			"name": "local",
			"url":  localSrcPath,
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesAddURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		r = httptest.NewRequest(http.MethodGet, "/control/upstream_dns_sources/status", nil)
		w = httptest.NewRecorder()
		srv.handleUpstreamSourcesStatus(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		resp := upstreamSourceStatusResp{}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
		require.Len(t, resp.Sources, 1)
		assert.Equal(t, "local", resp.Sources[0].Name)
		assert.Equal(t, localSrcPath, resp.Sources[0].URL)
		assert.Equal(t, uint64(1), resp.Sources[0].RulesCount)
	})

	t.Run("duplicate", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/add_url", reqBody(map[string]string{
			"name": "dup",
			"url":  localSrcPath,
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesAddURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("refresh", func(t *testing.T) {
		err = os.WriteFile(localSrcPath, []byte("[/example.org/]1.1.1.1\n[/example.net/]9.9.9.9\n"), 0o644)
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/refresh", reqBody(map[string]any{}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesRefresh(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		var body struct {
			Updated int `json:"updated"`
		}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
		assert.Equal(t, 1, body.Updated)
	})

	t.Run("set_enabled_false", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/set_url", reqBody(map[string]any{
			"url": localSrcPath,
			"data": map[string]any{
				"name":    "local-disabled",
				"url":     localSrcPath,
				"enabled": false,
			},
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesSetURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		r = httptest.NewRequest(http.MethodGet, "/control/upstream_dns_sources/status", nil)
		w = httptest.NewRecorder()
		srv.handleUpstreamSourcesStatus(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		resp := upstreamSourceStatusResp{}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
		require.Len(t, resp.Sources, 1)
		assert.Equal(t, "local-disabled", resp.Sources[0].Name)
		assert.False(t, resp.Sources[0].Enabled)
	})

	t.Run("set_name_only_does_not_refresh_timestamp", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/set_url", reqBody(map[string]any{
			"url": localSrcPath,
			"data": map[string]any{
				"name":    "local-disabled-renamed",
				"url":     localSrcPath,
				"enabled": false,
			},
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesSetURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		sources := srv.upstreamSources.all()
		require.Len(t, sources, 1)
		assert.Equal(t, "local-disabled-renamed", sources[0].Name)
		assert.True(t, sources[0].LastUpdated.IsZero())
	})

	t.Run("refresh_without_changes_advances_timestamp", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/set_url", reqBody(map[string]any{
			"url": localSrcPath,
			"data": map[string]any{
				"name":    "local-enabled",
				"url":     localSrcPath,
				"enabled": true,
			},
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesSetURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		before := srv.upstreamSources.all()[0].LastUpdated
		require.False(t, before.IsZero())

		// Ensure the shared interval would otherwise skip this source so the
		// forced manual refresh path is what advances LastUpdated.
		time.Sleep(time.Millisecond)

		r = httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/refresh", reqBody(map[string]any{}))
		w = httptest.NewRecorder()
		srv.handleUpstreamSourcesRefresh(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)

		var body struct {
			Updated int `json:"updated"`
		}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
		assert.Equal(t, 0, body.Updated)

		after := srv.upstreamSources.all()[0].LastUpdated
		assert.True(t, after.After(before))
	})

	t.Run("remove", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/remove_url", reqBody(map[string]string{
			"url": localSrcPath,
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesRemoveURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code)
	})
}

func TestServer_HandleTestUpstreamDNS_WithSources(t *testing.T) {
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	cacheDir := filepath.Join(tmpDir, "data", upstreamSourcesCacheDir)
	require.NoError(t, os.MkdirAll(cacheDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "1.txt"), []byte("[/example.org/]127.0.0.1\n"), 0o644))

	srv := createTestServer(t, &filtering.Config{
		FilteringEnabled: true,
		BlockingMode:     filtering.BlockingModeDefault,
		DataDir:          filepath.Join(tmpDir, "data"),
	}, ServerConfig{
		Config: Config{
			UpstreamDNS:  []string{"114.114.114.114:53"},
			UpstreamMode: proxy.UpstreamModeLoadBalance,
			UpstreamDNSSources: []UpstreamDNSSourceYAML{{
				Enabled: true,
				URL:     "https://example.test/source.txt",
				UpstreamDNSSource: UpstreamDNSSource{
					ID: 1,
				},
			}},
			EDNSClientSubnet: &EDNSClientSubnet{},
			ClientsContainer: EmptyClientsContainer{},
		},
		TLSConf:        &TLSConfig{},
		ConfModifier:   agh.EmptyConfigModifier{},
		ServePlainDNS:  true,
		UDPListenAddrs: []*net.UDPAddr{},
		TCPListenAddrs: []*net.TCPAddr{},
	}, testTLSManager)

	req := httptest.NewRequest(http.MethodPost, "/control/test_upstream_dns", io.NopCloser(bytes.NewReader([]byte(`{
		"upstream_dns": ["114.114.114.114:53"],
		"bootstrap_dns": [],
		"fallback_dns": [],
		"private_upstream": []
	}`))))
	w := httptest.NewRecorder()
	srv.handleTestUpstreamDNS(w, req.WithContext(ctx))
	assert.Equal(t, http.StatusOK, w.Code)

	srv.conf.UpstreamDNSFileName = filepath.Join(tmpDir, "upstreams-file.txt")
	require.NoError(t, os.WriteFile(srv.conf.UpstreamDNSFileName, []byte("114.114.114.114:53\n"), 0o644))
	req = httptest.NewRequest(http.MethodPost, "/control/test_upstream_dns", io.NopCloser(bytes.NewReader([]byte(`{
		"upstream_dns": ["114.114.114.114:53"],
		"bootstrap_dns": [],
		"fallback_dns": [],
		"private_upstream": []
	}`))))
	w = httptest.NewRecorder()
	srv.handleTestUpstreamDNS(w, req.WithContext(ctx))
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestServer_HandleUpstreamDNSSources_RejectsUnsafeAndInvalidContent(t *testing.T) {
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	tmpDir := t.TempDir()
	safeDir := filepath.Join(tmpDir, "safe")
	require.NoError(t, os.MkdirAll(safeDir, 0o755))

	invalidSrcPath := filepath.Join(safeDir, "invalid-upstreams.txt")
	require.NoError(t, os.WriteFile(invalidSrcPath, []byte("udp://://bad\n"), 0o644))

	unsafeSrcPath := filepath.Join(tmpDir, "unsafe-upstreams.txt")
	require.NoError(t, os.WriteFile(unsafeSrcPath, []byte("[/example.org/]1.1.1.1\n"), 0o644))

	filterDataDir := t.TempDir()
	srv := createTestServer(t, &filtering.Config{
		FilteringEnabled: true,
		BlockingMode:     filtering.BlockingModeDefault,
		DataDir:          filterDataDir,
		SafeFSPatterns:   []string{filepath.Join(safeDir, "*")},
	}, ServerConfig{
		Config: Config{
			UpstreamDNS:      []string{"114.114.114.114:53"},
			UpstreamMode:     proxy.UpstreamModeLoadBalance,
			EDNSClientSubnet: &EDNSClientSubnet{},
			ClientsContainer: EmptyClientsContainer{},
		},
		TLSConf:        &TLSConfig{},
		ConfModifier:   agh.EmptyConfigModifier{},
		ServePlainDNS:  true,
		UDPListenAddrs: []*net.UDPAddr{},
		TCPListenAddrs: []*net.TCPAddr{},
	}, testTLSManager)

	reqBody := func(v any) io.ReadCloser {
		b, e := json.Marshal(v)
		require.NoError(t, e)

		return io.NopCloser(bytes.NewReader(b))
	}

	t.Run("invalid_rules", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/add_url", reqBody(map[string]string{
			"name": "invalid",
			"url":  invalidSrcPath,
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesAddURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusBadRequest, w.Code)
		assert.Empty(t, srv.upstreamSources.all())
	})

	t.Run("unsafe_path", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/add_url", reqBody(map[string]string{
			"name": "unsafe",
			"url":  unsafeSrcPath,
		}))
		w := httptest.NewRecorder()
		srv.handleUpstreamSourcesAddURL(w, r.WithContext(ctx))
		require.Equal(t, http.StatusBadRequest, w.Code)
		assert.Empty(t, srv.upstreamSources.all())
	})
}

func TestServer_HandleUpstreamDNSSources_RefreshPartialSuccess(t *testing.T) {
	ctx := testutil.ContextWithTimeout(t, testTimeout)
	tmpDir := t.TempDir()
	goodSrcPath := filepath.Join(tmpDir, "good-upstreams.txt")
	badSrcPath := filepath.Join(tmpDir, "bad-upstreams.txt")
	require.NoError(t, os.WriteFile(goodSrcPath, []byte("[/example.org/]1.1.1.1\n"), 0o644))
	require.NoError(t, os.WriteFile(badSrcPath, []byte("[/example.net/]9.9.9.9\n"), 0o644))

	// Seed local caches; Prepare only loads on-disk caches and does not fetch.
	dataDir := filepath.Join(tmpDir, "data")
	cacheDir := filepath.Join(dataDir, upstreamSourcesCacheDir)
	require.NoError(t, os.MkdirAll(cacheDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "1.txt"), []byte("[/example.org/]1.1.1.1\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "2.txt"), []byte("[/example.net/]9.9.9.9\n"), 0o644))

	srv := createTestServer(t, &filtering.Config{
		FilteringEnabled: true,
		BlockingMode:     filtering.BlockingModeDefault,
		DataDir:          dataDir,
		SafeFSPatterns:   []string{filepath.Join(tmpDir, "*")},
	}, ServerConfig{
		Config: Config{
			UpstreamDNS:  []string{"114.114.114.114:53"},
			UpstreamMode: proxy.UpstreamModeLoadBalance,
			UpstreamDNSSources: []UpstreamDNSSourceYAML{{
				Enabled:           true,
				URL:               goodSrcPath,
				Name:              "good",
				UpstreamDNSSource: UpstreamDNSSource{ID: 1},
			}, {
				Enabled:           true,
				URL:               badSrcPath,
				Name:              "bad",
				UpstreamDNSSource: UpstreamDNSSource{ID: 2},
			}},
			EDNSClientSubnet: &EDNSClientSubnet{},
			ClientsContainer: EmptyClientsContainer{},
		},
		TLSConf:        &TLSConfig{},
		ConfModifier:   agh.EmptyConfigModifier{},
		ServePlainDNS:  true,
		UDPListenAddrs: []*net.UDPAddr{},
		TCPListenAddrs: []*net.TCPAddr{},
	}, testTLSManager)

	sourcesBefore := srv.upstreamSources.all()
	require.Len(t, sourcesBefore, 2)
	goodBefore := sourcesBefore[0].LastUpdated
	badBefore := sourcesBefore[1].LastUpdated
	require.False(t, goodBefore.IsZero())
	require.False(t, badBefore.IsZero())
	// Change sources so refresh updates the good one and fails the bad one.
	require.NoError(t, os.WriteFile(goodSrcPath, []byte("[/example.org/]8.8.8.8\n"), 0o644))
	require.NoError(t, os.WriteFile(badSrcPath, []byte("udp://://bad\n"), 0o644))

	reqBody := func(v any) io.ReadCloser {
		b, e := json.Marshal(v)
		require.NoError(t, e)

		return io.NopCloser(bytes.NewReader(b))
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/refresh", reqBody(map[string]any{}))
	srv.handleUpstreamSourcesRefresh(w, r.WithContext(ctx))
	require.Equal(t, http.StatusOK, w.Code)

	var body struct {
		Updated int `json:"updated"`
	}
	require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
	assert.Equal(t, 1, body.Updated)

	sources := srv.upstreamSources.all()
	require.Len(t, sources, 2)
	assert.False(t, sources[0].LastUpdated.IsZero())
	assert.Equal(t, badBefore, sources[1].LastUpdated)
	assert.NotEqual(t, goodBefore, sources[0].LastUpdated)
	_, statErr := os.Stat(sources[0].path(srv.upstreamSources.dataDir))
	assert.NoError(t, statErr)
}

func TestServer_HandleUpstreamDNSSources_RefreshAllFailuresSucceed(t *testing.T) {
	ctx := testutil.ContextWithTimeout(t, testTimeout)
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "upstreams.txt")
	require.NoError(t, os.WriteFile(srcPath, []byte("[/example.org/]1.1.1.1\n"), 0o644))

	// Seed the local cache so the source loads at startup.
	dataDir := filepath.Join(tmpDir, "data")
	cacheDir := filepath.Join(dataDir, upstreamSourcesCacheDir)
	require.NoError(t, os.MkdirAll(cacheDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "1.txt"), []byte("[/example.org/]1.1.1.1\n"), 0o644))

	srv := createTestServer(t, &filtering.Config{
		FilteringEnabled: true,
		BlockingMode:     filtering.BlockingModeDefault,
		DataDir:          dataDir,
		SafeFSPatterns:   []string{filepath.Join(tmpDir, "*")},
	}, ServerConfig{
		Config: Config{
			UpstreamDNS:  []string{"114.114.114.114:53"},
			UpstreamMode: proxy.UpstreamModeLoadBalance,
			UpstreamDNSSources: []UpstreamDNSSourceYAML{{
				Enabled:           true,
				URL:               srcPath,
				Name:              "source",
				UpstreamDNSSource: UpstreamDNSSource{ID: 1},
			}},
			EDNSClientSubnet: &EDNSClientSubnet{},
			ClientsContainer: EmptyClientsContainer{},
		},
		TLSConf:        &TLSConfig{},
		ConfModifier:   agh.EmptyConfigModifier{},
		ServePlainDNS:  true,
		UDPListenAddrs: []*net.UDPAddr{},
		TCPListenAddrs: []*net.TCPAddr{},
	}, testTLSManager)

	// Make the only source fail validation, like a filter list that cannot be
	// downloaded.
	require.NoError(t, os.WriteFile(srcPath, []byte("udp://://bad\n"), 0o644))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/control/upstream_dns_sources/refresh", nil)
	srv.handleUpstreamSourcesRefresh(w, r.WithContext(ctx))

	require.Equal(t, http.StatusOK, w.Code)

	var body struct {
		Updated int `json:"updated"`
	}
	require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
	assert.Zero(t, body.Updated)
}
