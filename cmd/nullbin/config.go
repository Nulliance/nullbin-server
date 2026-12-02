package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Nulliance/nullbin-server/internal/server"
	"github.com/Nulliance/nullbin-server/internal/storage"
)

type config struct {
	ListenAddr     string
	DataDir        string
	MaxSize        int64
	MaxStorage     int64
	MaxPending     int
	MaxPastes      int
	BehindHTTPS    bool
	TrustedProxies []netip.Prefix
	APIOnly        bool
	FrontendOrigin string
	Rooms          bool // Null Chats (in memory only)
	MOTD           string
}

const (
	defaultListenAddr = "127.0.0.1:8080"
	defaultDataDir    = "data"
	minMaxSize        = 64 << 10
)

var knownVars = map[string]bool{
	"NULLBIN_LISTEN_ADDR":     true,
	"NULLBIN_DATA_DIR":        true,
	"NULLBIN_MAX_SIZE":        true,
	"NULLBIN_MAX_STORAGE":     true,
	"NULLBIN_MAX_PENDING":     true,
	"NULLBIN_MAX_PASTES":      true,
	"NULLBIN_BEHIND_HTTPS":    true,
	"NULLBIN_TRUSTED_PROXIES": true,
	"NULLBIN_API_ONLY":        true,
	"NULLBIN_FRONTEND_ORIGIN": true,
	"NULLBIN_ROOMS":           true,
	"NULLBIN_MOTD":            true,
}

// loadConfig reads and validates the environment. Any bad value, and any
// unknown NULLBIN_* variable (likely a typo), is an error.
func loadConfig(environ []string) (config, error) {
	env := map[string]string{}
	var unknown []string
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "NULLBIN_") {
			continue
		}
		if !knownVars[k] {
			unknown = append(unknown, k)
			continue
		}
		env[k] = v
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return config{}, fmt.Errorf("unknown variables: %s", strings.Join(unknown, ", "))
	}

	cfg := config{
		ListenAddr: defaultListenAddr,
		DataDir:    defaultDataDir,
		MaxSize:    server.DefaultMaxSize,
		MaxStorage: storage.DefaultMaxBytes,
		MaxPending: storage.DefaultMaxPending,
		MaxPastes:  storage.DefaultMaxPastes,
		Rooms:      true,
	}
	var errs []error
	if v := env["NULLBIN_API_ONLY"]; v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, errors.New("NULLBIN_API_ONLY: must be true or false"))
		}
		cfg.APIOnly = b
	}
	if v, ok := env["NULLBIN_ROOMS"]; ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, errors.New("NULLBIN_ROOMS: must be true or false"))
		}
		cfg.Rooms = b
	}
	if v := env["NULLBIN_FRONTEND_ORIGIN"]; v != "" {
		if err := server.ValidateFrontendOrigin(v); err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_FRONTEND_ORIGIN: %w", err))
		}
		cfg.FrontendOrigin = v
	}
	if v := env["NULLBIN_MOTD"]; v != "" {
		if err := server.ValidateMOTD(v); err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_MOTD: %w", err))
		}
		cfg.MOTD = v
	}
	if v, ok := env["NULLBIN_LISTEN_ADDR"]; ok {
		if err := validateListenAddr(v); err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_LISTEN_ADDR: %w", err))
		}
		cfg.ListenAddr = v
	}
	if v, ok := env["NULLBIN_DATA_DIR"]; ok {
		if strings.TrimSpace(v) == "" || strings.ContainsRune(v, 0) {
			errs = append(errs, errors.New("NULLBIN_DATA_DIR: must be a non-empty path"))
		} else if err := dataDirOK(v); err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_DATA_DIR: %w", err))
		}
		cfg.DataDir = v
	}
	if v, ok := env["NULLBIN_MAX_SIZE"]; ok {
		n, err := parseSize(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_MAX_SIZE: %w", err))
		}
		cfg.MaxSize = n
	}
	if v, ok := env["NULLBIN_MAX_STORAGE"]; ok {
		n, err := parseSizeLimit(v, 1<<50)
		if err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_MAX_STORAGE: %w", err))
		}
		cfg.MaxStorage = n
	}
	if v, ok := env["NULLBIN_MAX_PENDING"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 4096 || strconv.Itoa(n) != v {
			errs = append(errs, errors.New("NULLBIN_MAX_PENDING: must be an integer from 1 to 4096"))
		}
		cfg.MaxPending = n
	}
	if v, ok := env["NULLBIN_MAX_PASTES"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10_000_000 || strconv.Itoa(n) != v {
			errs = append(errs, errors.New("NULLBIN_MAX_PASTES: must be an integer from 1 to 10000000"))
		}
		cfg.MaxPastes = n
	}
	if v, ok := env["NULLBIN_BEHIND_HTTPS"]; ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_BEHIND_HTTPS: %q is not true or false", v))
		}
		cfg.BehindHTTPS = b
	}
	if v, ok := env["NULLBIN_TRUSTED_PROXIES"]; ok && strings.TrimSpace(v) != "" {
		p, err := parseProxies(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("NULLBIN_TRUSTED_PROXIES: %w", err))
		}
		cfg.TrustedProxies = p
	}
	if err := errors.Join(errs...); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// validateListenAddr accepts "host:port" where host is empty, "localhost"
// or an IP literal, and port is 1-65535.
func validateListenAddr(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("%q is not host:port", v)
	}
	if host != "" && host != "localhost" {
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Errorf("host %q must be empty, localhost or an IP address", host)
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return fmt.Errorf("port %q must be a number from 1 to 65535", port)
	}
	return nil
}

// parseSize parses a byte count with an optional binary unit:
// 104857600, 100MiB, 512KiB, 1GiB (also K, M, G).
func parseSize(v string) (int64, error) { return parseSizeLimit(v, server.HardMaxSize) }

func parseSizeLimit(v string, maximum int64) (int64, error) {
	s := strings.TrimSpace(v)
	units := []struct {
		suffix string
		mult   int64
	}{
		{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30},
		{"K", 1 << 10}, {"M", 1 << 20}, {"G", 1 << 30}, {"B", 1},
	}
	mult := int64(1)
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			s, mult = strings.TrimSuffix(s, u.suffix), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || s[0] == '+' {
		return 0, fmt.Errorf("%q is not a positive size like 104857600 or 100MiB", v)
	}
	if n > maximum/mult {
		return 0, fmt.Errorf("%q exceeds the limit of %d bytes", v, maximum)
	}
	n *= mult
	if n < minMaxSize {
		return 0, fmt.Errorf("%q is below the minimum of 64KiB", v)
	}
	return n, nil
}

// privateRanges are the address blocks no public client comes from.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// dataDirOK refuses data directories that can only be mistakes: a
// filesystem root, or a path that climbs with "..". (Startup also refuses
// links and directories holding other things; see storage.)
func dataDirOK(v string) error {
	for _, part := range strings.FieldsFunc(filepath.ToSlash(v), func(r rune) bool { return r == '/' }) {
		if part == ".." {
			return errors.New(`must not contain ".."`)
		}
	}
	// A root is nothing but separators after its volume name (/, C:\, or a bare UNC prefix).
	if clean := filepath.Clean(v); strings.Trim(clean[len(filepath.VolumeName(clean)):], `/\`) == "" {
		return errors.New("must not be the filesystem root; give a directory of its own, such as /data")
	}
	return nil
}

// proxyRangeOK reports whether p is narrow enough to name proxies. A public
// range may be as wide as a proxy fleet one runs (/24 for IPv4, /48 for
// IPv6). Anything wider would trust X-Forwarded-For from strangers who can
// reach the server from inside it, so every per-network limit would key on an
// address they chose: 0.0.0.0/12 holds cloud providers' addresses, and a /29
// of IPv6 holds whole networks. Wider ranges only inside private, shared or
// loopback space, which the internet cannot send from.
func proxyRangeOK(p netip.Prefix) bool {
	if (p.Addr().Is4() && p.Bits() >= 24) || (p.Addr().Is6() && p.Bits() >= 48) {
		return true
	}
	for _, r := range privateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// parseProxies parses comma-separated IPs or CIDR prefixes.
func parseProxies(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, errors.New("empty entry")
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("%q is not a valid CIDR prefix", item)
			}
			if p != p.Masked() {
				return nil, fmt.Errorf("%q has host bits set; did you mean %s?", item, p.Masked())
			}
			if p.Addr().Is4In6() || p.Addr().Zone() != "" {
				return nil, fmt.Errorf("%q: write IPv4 prefixes in IPv4 form, without zones", item)
			}
			// A range this wide is no proxy: it would trust X-Forwarded-For
			// from strangers, so every per-network limit would key on an
			// address the client chose (see proxyRangeOK).
			if !proxyRangeOK(p) {
				return nil, fmt.Errorf("%q is too wide to be a proxy range (public ranges at most /24 for IPv4 and /48 for IPv6; wider only inside private space such as 10.0.0.0/8 or fc00::/7)", item)
			}
			out = append(out, p)
			continue
		}
		ip, err := netip.ParseAddr(item)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("%q is not a valid IP address", item)
		}
		ip = ip.Unmap()
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
	}
	return out, nil
}
